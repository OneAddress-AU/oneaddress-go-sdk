// Package oneaddress provides the official Go SDK for OneAddress partner
// webhook integrations.
//
// # Quick start
//
//	handler := oneaddress.NewHandler(
//	    os.Getenv("WEBHOOK_SECRET"),
//	    os.Getenv("PARTNER_PRIVATE_KEY_PEM"),
//	    func(event oneaddress.UpdateEvent) error {
//	        log.Printf("Address update for %s: %s", event.Customer.Email, event.Address.Street)
//	        // persist to your database
//	        return nil
//	    },
//	)
//
//	http.HandleFunc("/webhook", func(w http.ResponseWriter, r *http.Request) {
//	    body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
//	    if err != nil {
//	        http.Error(w, `{"error":"body too large"}`, http.StatusRequestEntityTooLarge)
//	        return
//	    }
//	    headers := make(map[string]string)
//	    for k := range r.Header {
//	        headers[strings.ToLower(k)] = r.Header.Get(k)
//	    }
//	    status, resp := handler.Handle(string(body), headers)
//	    w.Header().Set("Content-Type", "application/json")
//	    w.WriteHeader(status)
//	    json.NewEncoder(w).Encode(resp)
//	})
package oneaddress

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gohkdf "golang.org/x/crypto/hkdf"
)

// ── Types ─────────────────────────────────────────────────────────────────────

// EncryptedPayload is the address_encrypted object from a OneAddress webhook body.
type EncryptedPayload struct {
	EphemeralPublicKey string `json:"ephemeralPublicKey"`
	IV                 string `json:"iv"`
	Ciphertext         string `json:"ciphertext"`
	HKDFSalt           string `json:"hkdfSalt,omitempty"`
}

// Address holds the decrypted consumer address fields.
type Address struct {
	Street    string
	Suburb    string
	State     string
	Postcode  string
	Country   string
	UpdatedAt string
}

// Customer holds the consumer identity fields included with every webhook.
type Customer struct {
	Email string
	Name  string
	// KnownNames + AccountNumber are cleartext fields present on the customer
	// block of account.verify events (and forwarded on address.updated for
	// record matching).
	KnownNames    []string
	AccountNumber string
}

// IDVerification is the server-built identity-verification attestation present
// on production dispatches (absent on BYPASS_STRIPE test flows).
// IDVerification.Method is "identity_document" (document plus biometric
// check), "digital_identity" (a verified digital identity) or "mock".
type IDVerification struct {
	VerificationRef string `json:"verification_ref"`
	Method          string `json:"method"`
	VerifiedAt      string `json:"verified_at"`
	CertificateID   string `json:"certificate_id"`
	Verified        bool   `json:"verified"`
	Platform        string `json:"platform"`
}

// UpdateEvent is fired when a consumer dispatches an address update.
type UpdateEvent struct {
	Event          string
	Version        string
	ID             string
	PartnerID      string
	DispatchID     string
	Timestamp      int64
	Customer       Customer
	// Address is the new postal address when this update concerns one. ZERO
	// (every field empty) when it does not: a contact-only update carries no
	// address at all, and you will only ever receive one of those if you
	// declared the kind with WithAcceptedUpdateTypes. Read UpdateTypes rather
	// than testing fields for emptiness.
	Address        Address
	// UpdateTypes says which kinds of detail this update concerns, read
	// LITERALLY off the decrypted envelope: "address", "phone" and/or "email".
	// Always at least one entry. Legacy single-blob dispatches are address-only.
	//
	// YOUR CONFIRMATION COVERS THE WHOLE DELIVERY, NOT EACH KIND IN IT. There
	// is one /api/confirm status per dispatch, and none of the four values
	// (confirmed, already_current, failed, no_match) can say you applied the
	// address and not the phone number. So write every kind in this list in
	// the same unit of work, succeeding or failing together.
	//
	// If your system cannot do that for a kind, stop accepting that kind (My
	// Profile in the partner portal) rather than applying it on a best-effort
	// basis. Refusing it is visible: OneAddress never sends it and tells the
	// consumer so. A partial application is not - it reads to the consumer as
	// a complete one, and neither side can tell the two apart.
	UpdateTypes    []string
	// NewPhone is the new telephone number in E.164 form, when this update
	// concerns one, otherwise "". OneAddress has verified the consumer holds it.
	NewPhone       string
	// NewEmail is the new email address, lowercased, when this update concerns
	// one, otherwise "". OneAddress has verified the consumer receives mail there.
	NewEmail       string
	Raw            map[string]any
	// LOA is the LEGACY cleartext Letter of Authority block, present only on
	// pre-D5 wire shapes (and on address.verify). On D5 address.updated it is
	// nil — consent arrives encrypted; see D5LOA / LoaRef.
	LOA map[string]any
	// D5LOA is the decrypted, signed D5 Letter of Authority recovered from a
	// `loa_encrypted` block (D5 address.updated only). Nil when absent.
	D5LOA *OneAddressD5LOA
	// LoaRef is base64url(SHA-256(canonical D5 LOA form)) — echo this in your
	// /api/confirm callback's `loa_ref` field so OneAddress can verify
	// proof-of-receipt. Empty when there was no loa_encrypted block.
	LoaRef         string
	IDVerification *IDVerification // IDV attestation, if present
	// EffectiveDate is the day the change takes effect, "YYYY-MM-DD". Set on a
	// scheduled move, which OneAddress sends early enough for the notice period
	// you set on the portal's Notice card, so it can arrive before the customer
	// moves. Apply the change from this date, not from receipt (for example,
	// start billing at the new address on it). Empty on an immediate update. A
	// body carrying a malformed value is refused with 400 before onUpdate runs.
	EffectiveDate string
	// Product is the product line this customer's account sits under, when you
	// have set up product lines in the partner portal: route on Product.Code.
	// Nil for a plain account and on legacy dispatches. A malformed sealed
	// value is also nil (logged), and the update is still delivered.
	Product *Product
}

// IsISODate reports whether v is a real calendar date written "YYYY-MM-DD".
// "2026-02-30" is false.
func IsISODate(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) != 10 {
		return false
	}
	t, err := time.Parse("2006-01-02", s)
	return err == nil && t.Format("2006-01-02") == s
}

// AccountVerifyEvent is fired for a pre-payment account-existence check during
// the guest flow. It carries no address. Customer (name + known_names +
// account_number) is decrypted for you from customer_encrypted, in either
// shape, or read from the cleartext customer block on a dispatch that
// pre-dates encryption. Respond with {status: "match" | "no_match" | "no_account"}.
type AccountVerifyEvent struct {
	Event      string
	Version    string
	ID         string
	PartnerID  string
	DispatchID string
	Timestamp  int64
	UserID     string
	Customer   Customer
	Raw        map[string]any
}

// TestEvent is a decrypted connection-verification or stress-test record.
//
// "address.test" is the single-partner connection-verification ping (five are
// sent before a partner goes live); "address.test-dispatch" is the same
// fabricated, encrypted record sent by the admin stress test. Both reach the
// WithTest callback and NEVER onUpdate: the identity and address inside are
// fabricated, so writing them to a record would put fictitious data into real
// customer records. Deliberately a distinct type from UpdateEvent so nothing
// that accepts an update accepts one of these.
type TestEvent struct {
	Event     string
	PartnerID string
	Timestamp int64
	// Index is the 1-based position within this verification run (0 if absent).
	Index int
	// HasIndex reports whether the record carried a numeric index.
	HasIndex bool
	// Total is how many records this run sends in total (0 if absent).
	Total int
	// VerificationID names the verification run this record belongs to.
	VerificationID string
	// Customer is a FABRICATED identity. Never write it to a record.
	Customer Customer
	// Address is a FABRICATED address.
	Address Address
	Raw     map[string]any
}

// RetractionEvent is "update.retracted": OneAddress telling you to disregard
// an update it already delivered, because the identity check that authorised
// it is believed not to have been passed by the consumer (or it was sent in
// error). It carries no address and nothing encrypted. RetractsDispatchID is
// the original delivery's X-OneAddress-Dispatch (UpdateEvent.DispatchID), and
// RetractsUpdateID the original body's update_id (HasRetractsUpdateID is false
// for a legacy delivery that carried none).
type RetractionEvent struct {
	Event               string
	Version             string
	PartnerID           string
	Timestamp           int64
	DispatchID          string
	Action              string
	Reason              string
	RetractsDispatchID  string
	RetractsUpdateID    int64
	HasRetractsUpdateID bool
	Raw                 map[string]any
}

// RetractionReasons are the reason codes update.retracted can carry.
var RetractionReasons = []string{"suspected_fraud", "consumer_disputed", "issued_in_error"}

// ── Signature verification ─────────────────────────────────────────────────

// VerifySignature verifies the HMAC-SHA256 OneAddress webhook signature.
// OneAddress signs: timestamp + "." + rawBody with the webhook secret.
// Returns true if the signature matches.
func VerifySignature(rawBody, signature, timestamp, secret string) bool {
	// An empty secret is a misconfiguration, never a key: an HMAC under it is
	// something anyone can compute, so it verifies nothing.
	if secret == "" {
		return false
	}
	payload := timestamp + "." + rawBody
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	expected := hex.EncodeToString(mac.Sum(nil))

	sigBytes, err := hex.DecodeString(signature)
	if err != nil {
		return false
	}
	expBytes, err := hex.DecodeString(expected)
	if err != nil {
		return false
	}
	if len(sigBytes) != len(expBytes) {
		return false
	}
	return subtle.ConstantTimeCompare(sigBytes, expBytes) == 1
}

// IsFreshTimestamp returns true if the timestamp string is within toleranceSecs
// of the current wall-clock time. Pass toleranceSecs=300 for the default 5-minute window.
func IsFreshTimestamp(timestamp string, toleranceSecs int) bool {
	// Digits-only, in parity with the TS/Python/Java/C# `^\d+$` gate.
	// strconv.ParseInt would otherwise accept a leading '+'/'-', which the
	// other SDKs reject; OneAddress never emits a sign-prefixed timestamp.
	// At most twelve digits, the parity bound with the other SDKs: twelve
	// digits of Unix seconds runs past the year 30000.
	if len(timestamp) > 12 || !isAllDigits(timestamp) {
		return false
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false
	}
	diff := time.Now().Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	return diff <= int64(toleranceSecs)
}

// isAllDigits reports whether s is non-empty and consists solely of ASCII
// digits 0-9 (equivalent to the `^\d+$` guard the other SDKs use).
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// VerifyWithGrace verifies with grace-window fallback for webhook secret rotations.
//
// Algorithm:
//  1. Try currentSecret — return true immediately if it passes.
//  2. If previous is non-nil and graceUntil is non-nil and in the future,
//     try the previous secret.
//  3. Otherwise return false.
//
// A wrapper over MatchingWebhookSecret, which also says which secret matched.
func VerifyWithGrace(rawBody, timestamp, signature, current string, previous *string, graceUntil *time.Time) bool {
	_, ok := MatchingWebhookSecret(rawBody, timestamp, signature, current, previous, graceUntil)
	return ok
}

// ── Base64 helpers ─────────────────────────────────────────────────────────

// decodeB64 decodes standard or URL-safe base64, with or without padding.
func decodeB64(s string) ([]byte, error) {
	// Try standard encoding first (with padding normalisation)
	padded := s
	if rem := len(padded) % 4; rem != 0 {
		padded += strings.Repeat("=", 4-rem)
	}
	if b, err := base64.StdEncoding.DecodeString(padded); err == nil {
		return b, nil
	}
	// Fall back to URL-safe (raw, no padding)
	return base64.RawURLEncoding.DecodeString(s)
}

// ── Address decryption ─────────────────────────────────────────────────────

// DecryptAddress decrypts an ECDH P-256 + HKDF-SHA256 + AES-256-GCM encrypted
// address payload using the partner's PKCS#8 private key.
//
// privateKeyPKCS8B64 may be a bare base64-encoded DER blob or a full PEM string —
// the function strips PEM headers automatically.
func DecryptAddress(payload EncryptedPayload, privateKeyPKCS8B64, partnerID string) (map[string]any, error) {
	// ── Load private key ─────────────────────────────────────────────────────
	ecdhPrivKey, err := loadECDHPrivateKey(privateKeyPKCS8B64)
	if err != nil {
		return nil, err
	}

	// ── Import ephemeral public key ───────────────────────────────────────────
	ephemeralBytes, err := decodeB64(payload.EphemeralPublicKey)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: decode ephemeralPublicKey: %w", err)
	}
	ephemeralKey, err := ecdh.P256().NewPublicKey(ephemeralBytes)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: parse ephemeral public key: %w", err)
	}

	// ── ECDH shared secret ────────────────────────────────────────────────────
	sharedSecret, err := ecdhPrivKey.ECDH(ephemeralKey)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: ECDH derive: %w", err)
	}

	// ── HKDF-SHA256 ───────────────────────────────────────────────────────────
	// Salt: decoded hkdfSalt when present; nil (= 32 zero bytes per RFC 5869)
	// when absent. golang.org/x/crypto/hkdf maps nil → zeros of hash length.
	var salt []byte
	if payload.HKDFSalt != "" {
		salt, err = decodeB64(payload.HKDFSalt)
		if err != nil {
			return nil, fmt.Errorf("oneaddress: decode hkdfSalt: %w", err)
		}
	}

	info := []byte("oneaddress:" + partnerID)
	hkdfReader := gohkdf.New(sha256.New, sharedSecret, salt, info)
	aesKey := make([]byte, 32)
	if _, err = io.ReadFull(hkdfReader, aesKey); err != nil {
		return nil, fmt.Errorf("oneaddress: HKDF derive AES key: %w", err)
	}

	// ── AES-256-GCM decrypt ────────────────────────────────────────────────────
	iv, err := decodeB64(payload.IV)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: decode IV: %w", err)
	}
	ciphertextWithTag, err := decodeB64(payload.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: decode ciphertext: %w", err)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: create GCM: %w", err)
	}
	// gcm.Open panics on a nonce of the wrong length, so a malformed IV is
	// refused here as an error.
	if len(iv) != gcm.NonceSize() {
		return nil, fmt.Errorf("oneaddress: IV is %d bytes, want %d", len(iv), gcm.NonceSize())
	}

	// ciphertextWithTag = ciphertext || 16-byte auth tag (GCM overhead)
	plaintext, err := gcm.Open(nil, iv, ciphertextWithTag, nil)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: AES-GCM decrypt: %w", err)
	}

	var result map[string]any
	if err = json.Unmarshal(plaintext, &result); err != nil {
		return nil, fmt.Errorf("oneaddress: unmarshal plaintext JSON: %w", err)
	}
	return result, nil
}

// ── Handler ────────────────────────────────────────────────────────────────

// IdempotencyStore deduplicates retried webhook deliveries by dispatch id.
// Has reports whether a dispatch id has already been processed; Set records it.
//
// Has and Set are two calls with a window between them: a relay retry arriving
// while the first attempt is still in the callback sees "not seen" and is
// processed too. A store that also implements [AtomicIdempotencyStore] is
// asked once, atomically, instead; [MemoryIdempotencyStore] does.
type IdempotencyStore interface {
	Has(dispatchID string) bool
	Set(dispatchID string)
}

// IdempotencyClaim is what [AtomicIdempotencyStore.Claim] found. It mirrors
// the TypeScript SDK's IdempotencyClaim.
type IdempotencyClaim string

const (
	// ClaimFresh: never seen. Process it.
	ClaimFresh IdempotencyClaim = "fresh"
	// ClaimRetryAfterIncomplete: seen, but an earlier attempt never completed
	// and its claim has lapsed. Process it again.
	ClaimRetryAfterIncomplete IdempotencyClaim = "retry-after-incomplete"
	// ClaimInProgress: seen, not completed, and the earlier claim is still
	// live. Not processed; the handler answers 503 dispatch_in_progress.
	ClaimInProgress IdempotencyClaim = "in-progress"
	// ClaimDuplicate: seen and completed. Skipped.
	ClaimDuplicate IdempotencyClaim = "duplicate"
)

// InProgressRetryAfterSecs is the retry_after a 503 dispatch_in_progress
// carries. Set it as the response's Retry-After header.
const InProgressRetryAfterSecs = 30

// AtomicIdempotencyStore is an [IdempotencyStore] with an atomic claim. When a
// store implements it, the handler uses Claim and Complete and never Has/Set.
//
// Claim must be a single atomic operation (an INSERT ... ON CONFLICT DO
// NOTHING, a Redis SET NX, a conditional write), and taking over a lapsed
// claim must be atomic too. Complete is called only after the callback
// returned without error. Release gives up a claim that did not complete, so
// the next delivery can take it at once instead of waiting out the lease.
type AtomicIdempotencyStore interface {
	IdempotencyStore
	Claim(dispatchID string) IdempotencyClaim
	Complete(dispatchID string)
	Release(dispatchID string)
}

// MemoryIdempotencyStore is an in-process [AtomicIdempotencyStore]. It does
// not survive a restart and is not shared between processes: several
// processes behind one URL need a shared store implementing the same methods.
// An incomplete claim older than its lease (default 120 s, the TypeScript SDK
// SQL store's) is presumed dead and can be taken over.
type MemoryIdempotencyStore struct {
	mu    sync.Mutex
	lease time.Duration
	rows  map[string]memoryClaim
}

type memoryClaim struct {
	completed bool
	at        time.Time
}

// NewMemoryIdempotencyStore returns an empty store. lease <= 0 means the
// default, 120 seconds.
func NewMemoryIdempotencyStore(lease time.Duration) *MemoryIdempotencyStore {
	if lease <= 0 {
		lease = 120 * time.Second
	}
	return &MemoryIdempotencyStore{lease: lease, rows: map[string]memoryClaim{}}
}

// Claim atomically claims a dispatch for processing.
func (m *MemoryIdempotencyStore) Claim(dispatchID string) IdempotencyClaim {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.rows[dispatchID]
	switch {
	case !ok:
		m.rows[dispatchID] = memoryClaim{at: now}
		return ClaimFresh
	case row.completed:
		return ClaimDuplicate
	case now.Sub(row.at) < m.lease:
		return ClaimInProgress
	default:
		m.rows[dispatchID] = memoryClaim{at: now}
		return ClaimRetryAfterIncomplete
	}
}

// Complete records a claimed dispatch as processed.
func (m *MemoryIdempotencyStore) Complete(dispatchID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows[dispatchID] = memoryClaim{completed: true, at: time.Now()}
}

// Release removes an incomplete claim. A completed one is kept.
func (m *MemoryIdempotencyStore) Release(dispatchID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if row, ok := m.rows[dispatchID]; ok && !row.completed {
		delete(m.rows, dispatchID)
	}
}

// Has reports whether a dispatch completed. Kept so the store also satisfies
// the legacy interface.
func (m *MemoryIdempotencyStore) Has(dispatchID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rows[dispatchID].completed
}

// Set records a dispatch as completed.
func (m *MemoryIdempotencyStore) Set(dispatchID string) { m.Complete(dispatchID) }

// Handler is a framework-agnostic OneAddress webhook handler.
type Handler struct {
	webhookSecret      string
	privateKeyPKCS8B64 string
	onUpdate           func(UpdateEvent) error
	onVerify           func(UpdateEvent) (map[string]any, error)
	onAccountVerify    func(AccountVerifyEvent) (map[string]any, error)
	onTest             func(TestEvent) error
	onRetraction       func(RetractionEvent) error
	toleranceSecs      int
	previousSecret     *string
	graceUntil         *time.Time
	idempotency        IdempotencyStore
	keyID              string
	// acceptedUpdateTypes is what this receiver's CODE declares it can handle.
	// See WithAcceptedUpdateTypes.
	acceptedUpdateTypes []string
	// keyOps, when set, replaces privateKeyPKCS8B64 for the session-envelope
	// paths. See WithPrivateKeyOperations.
	keyOps PrivateKeyOperations
	// loaPublicKeyPem is OneAddress's LOA signing key. See WithLoaPublicKey.
	loaPublicKeyPem string
	// requireLoa is the explicit WithRequireLoa choice; nil means on.
	requireLoa *bool
	// loaKeyBaseURL is where the LOA key is fetched from when none is pinned.
	// See WithLoaPublicKeyBaseURL.
	loaKeyBaseURL string
	// partnerID is this receiver's own partner id. See WithPartnerID.
	partnerID string
	// allowedCallbackHosts widens the verify-result host pin. See
	// WithAllowedCallbackHosts.
	allowedCallbackHosts []string
	// callbackHTTPClient sends the verify-result callback; nil is the default.
	callbackHTTPClient *http.Client
}

// MaxToleranceSecs is the longest replay tolerance that still means anything:
// one day. WithToleranceSecs refuses anything above it.
const MaxToleranceSecs = 86400

// warnedConsentUnverified makes the "consent is unverified" warning fire once
// per process rather than once per delivery.
var warnedConsentUnverified atomic.Bool

// internalHandlerError is the 500 for a failure whose detail belongs in the
// operator's log and not in the response. The body is the same fixed string
// the TypeScript SDK sends, so nothing an error carries (a database message, a
// file path, a value from the record) travels back to the caller.
func internalHandlerError(err error) map[string]any {
	log.Printf("[OneAddress SDK] Handler error: %v", err)
	return map[string]any{"error": "Internal handler error"}
}

// refuse500 is a 500 the SDK itself decided on, with a fixed code and a
// description written here rather than taken from a caller's error.
func refuse500(code, detail string) map[string]any {
	log.Printf("[OneAddress SDK] refused (%s): %s", code, detail)
	return map[string]any{"ok": false, "error": code, "detail": detail}
}

// updateKinds is the closed vocabulary of changed-detail kinds, in canonical order.
var updateKinds = []string{"address", "phone", "email"}

// normaliseAcceptedUpdateTypes coerces a declaration into a protocol-valid
// list: address always present, unknown names dropped, canonical order, no
// duplicates. Fails closed in every direction, because this value is what the
// relay is TOLD the receiver can handle.
func normaliseAcceptedUpdateTypes(raw []string) []string {
	kept := map[string]bool{}
	for _, k := range raw {
		kept[k] = true
	}
	out := make([]string, 0, len(updateKinds))
	for _, k := range updateKinds {
		if k == "address" || kept[k] {
			out = append(out, k)
		}
	}
	return out
}

// readUpdateTypes reads update_types off a decrypted envelope, LITERALLY.
//
// Absent or empty means address-only. Otherwise every entry must be a kind this
// build knows, or ok is false and the caller refuses the dispatch. Deliberately
// NOT normalised through normaliseAcceptedUpdateTypes: that forces address in,
// and a consumer who changed only their phone number sends ["phone"]. Widening
// it would tell the receiver an address changed when it did not.
func readUpdateTypes(raw []string) (kinds []string, ok bool) {
	if len(raw) == 0 {
		return []string{"address"}, true
	}
	seen := map[string]bool{}
	for _, k := range raw {
		known := false
		for _, u := range updateKinds {
			if k == u {
				known = true
				break
			}
		}
		if !known {
			return nil, false
		}
		if !seen[k] {
			seen[k] = true
			kinds = append(kinds, k)
		}
	}
	return kinds, true
}

// declaredKinds returns a copy of the declaration for a response body.
func (h *Handler) declaredKinds() []string {
	if len(h.acceptedUpdateTypes) == 0 {
		return []string{"address"}
	}
	return append([]string(nil), h.acceptedUpdateTypes...)
}

// NewHandler creates a new Handler.
//
// webhookSecret is the HMAC-SHA256 secret from the Partner Portal.
// privateKeyPKCS8B64 is the PKCS#8 base64-encoded private key (PEM or bare DER).
// onUpdate is called for every address.updated event.
//
// Optional behaviour (address.verify, account.verify, secret-rotation grace,
// idempotency, custom tolerance) is wired via the chainable WithX setters.
func NewHandler(webhookSecret, privateKeyPKCS8B64 string, onUpdate func(UpdateEvent) error) *Handler {
	return &Handler{
		webhookSecret:       webhookSecret,
		privateKeyPKCS8B64:  privateKeyPKCS8B64,
		onUpdate:            onUpdate,
		toleranceSecs:       300,
		acceptedUpdateTypes: []string{"address"},
	}
}

// WithPrivateKeyOperations supplies a PrivateKeyOperations delegate in place of
// the raw private key, for a key held in a KMS or HSM that will not export it.
// Pass "" as NewHandler's privateKeyPKCS8B64 when using this.
//
// The delegate covers the session-envelope paths (address.updated and
// contact.updated D5 bodies, loa_encrypted, and customer_encrypted on
// account.verify in the session shape, which an RSA-OAEP or X-Wing key
// receives), passed straight through to DecryptSessionWith and
// DecryptLoaEncryptedWith. The legacy single-blob paths (address_encrypted,
// and customer_encrypted in the ECDH shape) derive the AES key in-process from
// the raw key; with a delegate set they are refused with a 500 that names the
// delegate, rather than failing inside a key parse.
func (h *Handler) WithPrivateKeyOperations(ops PrivateKeyOperations) *Handler {
	h.keyOps = ops
	return h
}

// decryptSession routes a session envelope to the delegate or the raw key.
func (h *Handler) decryptSession(share SessionKeyShare, envelope, partnerID string) (*SessionData, error) {
	if h.keyOps != nil {
		return DecryptSessionWith(share, envelope, h.keyOps, partnerID)
	}
	return DecryptSession(share, envelope, h.privateKeyPKCS8B64, partnerID)
}

// decryptSessionPlaintext is decryptSession without the unmarshal: the
// decrypted session JSON, for a caller that must read fields as sealed.
func (h *Handler) decryptSessionPlaintext(share SessionKeyShare, envelope, partnerID string) ([]byte, error) {
	if h.keyOps != nil {
		return decryptSessionCore(share, envelope, "", h.keyOps, partnerID)
	}
	return decryptSessionRaw(share, envelope, h.privateKeyPKCS8B64, partnerID)
}

// decryptLegacy runs DecryptAddress with the raw key, or refuses by name when a
// delegate is configured: the legacy blob cannot be opened by one.
func (h *Handler) decryptLegacy(purpose string, payload EncryptedPayload, partnerID string) (map[string]any, error) {
	if h.keyOps != nil {
		return nil, fmt.Errorf("oneaddress: %s needs the raw private key; a PrivateKeyOperations delegate (%q) covers session envelopes only", purpose, h.keyOps.Name())
	}
	return DecryptAddress(payload, h.privateKeyPKCS8B64, partnerID)
}

// WithAcceptedUpdateTypes declares, in code, which kinds of changed detail this
// receiver can handle: "address", "phone" and/or "email". Default address-only.
//
// The declaration rides every authenticated 2xx acknowledgement as
// accepted_update_types, so the conformance run can read it, probe each
// declared kind, probe an undeclared one and require a refusal, and fail the run
// when the partner portal promises a kind the code did not declare. It is
// withheld from a 401, so an unsigned caller learns nothing.
//
// A dispatch carrying a kind NOT declared here is refused with
// 422 update_type_not_accepted BEFORE onUpdate runs and WITHOUT marking the
// dispatch seen, so OneAddress's retry after you widen the declaration is
// reprocessed rather than dismissed as a duplicate. Address is always accepted;
// unknown names are dropped.
func (h *Handler) WithAcceptedUpdateTypes(kinds ...string) *Handler {
	h.acceptedUpdateTypes = normaliseAcceptedUpdateTypes(kinds)
	return h
}

// WithVerify registers a handler for address.verify events. Return
// {"match": bool} and optionally {"note": string}.
//
// OneAddress reads the outcome only from a POST to the callback_url in the
// webhook body, which the handler makes for you after fn returns (see
// SendVerifyResult). The map is still merged into the 200 response body for
// compatibility, but nothing on the OneAddress side reads it. A missing match,
// a missing callback_url or callback_token, or a failed callback is logged and
// the webhook is still answered 200.
func (h *Handler) WithVerify(fn func(UpdateEvent) (map[string]any, error)) *Handler {
	h.onVerify = fn
	return h
}

// WithAllowedCallbackHosts names extra hosts the address.verify result may be
// POSTed to, beside oneaddress.io and its subdomains. For a staging or
// self-hosted relay ONLY: callback_url arrives on the wire, so every host added
// is one a forged address.verify could send your callback token to.
func (h *Handler) WithAllowedCallbackHosts(hosts ...string) *Handler {
	h.allowedCallbackHosts = append([]string(nil), hosts...)
	return h
}

// WithCallbackHTTPClient sets the client the address.verify result callback is
// sent with. The default has a 10 second timeout and refuses redirects; a
// client you supply is used as given.
func (h *Handler) WithCallbackHTTPClient(c *http.Client) *Handler {
	h.callbackHTTPClient = c
	return h
}

// WithAccountVerify registers a handler for pre-payment account.verify events.
// Return {"status": "match" | "no_match" | "no_account"}.
func (h *Handler) WithAccountVerify(fn func(AccountVerifyEvent) (map[string]any, error)) *Handler {
	h.onAccountVerify = fn
	return h
}

// WithTest registers a handler for "address.test" (connection verification)
// and "address.test-dispatch" (admin stress test) records. Each is a real
// signed D5 dispatch carrying FABRICATED data; the handler decrypts it exactly
// like a real dispatch (including via WithPrivateKeyOperations), passes it to
// fn (never to onUpdate) and replies
// {"ok": true, "test": true, "verification": true, "index": n}.
//
// The portal's connection check counts a probe as decrypted ONLY when the
// reply carries verification: true, so implement this to pass it. Without it,
// test records are acknowledged {"ok": true, "skipped": true} and the receiver
// reads as "decrypted 0 of 5".
func (h *Handler) WithTest(fn func(TestEvent) error) *Handler {
	h.onTest = fn
	return h
}

// WithRetraction registers a handler for "update.retracted". In fn: treat the
// update named by ev.RetractsDispatchID as not authorised by the consumer,
// restore the value it replaced or flag the record for review, send nothing to
// the new address, phone or email it carried, and record the retraction
// durably. Return nil and the handler replies {"ok": true, "retracted": true},
// which OneAddress records as your acknowledgement. Return an error and it
// replies 500, so OneAddress retries. Without it the event is acknowledged
// {"ok": true, "skipped": true} and OneAddress records it as not acted on.
func (h *Handler) WithRetraction(fn func(RetractionEvent) error) *Handler {
	h.onRetraction = fn
	return h
}

// WithGraceSecret accepts a previous webhook secret during the 24h rotation
// grace window. Signatures are accepted under the previous secret until
// graceUntil passes.
func (h *Handler) WithGraceSecret(previousSecret string, graceUntil time.Time) *Handler {
	h.previousSecret = &previousSecret
	h.graceUntil = &graceUntil
	return h
}

// WithIdempotencyStore wires a store that dedups retried deliveries by dispatch id.
func (h *Handler) WithIdempotencyStore(store IdempotencyStore) *Handler {
	h.idempotency = store
	return h
}

// WithToleranceSecs overrides the replay-window tolerance (default 300).
//
// It must be a positive number of seconds no larger than MaxToleranceSecs (one
// day). Anything else PANICS, at construction, as regexp.MustCompile does for a
// malformed pattern: zero accepts almost nothing, a negative value accepts
// nothing at all, and a very large one accepts every replay. The value is the
// operator's own configuration, so it is refused before a request arrives.
func (h *Handler) WithToleranceSecs(secs int) *Handler {
	if secs <= 0 || secs > MaxToleranceSecs {
		panic(fmt.Sprintf("oneaddress: WithToleranceSecs must be a positive number of seconds up to %d, got %d", MaxToleranceSecs, secs))
	}
	h.toleranceSecs = secs
	return h
}

// WithLoaPublicKey supplies OneAddress's ECDSA P-256 LOA signing public key
// (SPKI PEM or bare base64 DER, served at /.well-known/oneaddress-loa-key.pem).
//
// Every address.updated and contact.updated dispatch must carry a
// loa_encrypted block that decrypts, verifies under OneAddress's key and names
// the same update_uid as the envelope it arrived with. Anything else is
// refused with a 500 before onUpdate runs, so OneAddress retries and records
// the failure. Pinning the key here avoids the fetch the handler otherwise
// makes (24 Oct 2026): with requireLoa on, the default, and no key pinned, it
// fetches the published key from WithLoaPublicKeyBaseURL (default
// https://oneaddress.io) and caches it for a day. A key it cannot get refuses
// the dispatch with 500 loa_key_unavailable.
//
// address.verify carries no loa_encrypted, so this does not apply to it.
func (h *Handler) WithLoaPublicKey(pem string) *Handler {
	h.loaPublicKeyPem = pem
	return h
}

// WithRequireLoa decides whether an address.updated or contact.updated
// dispatch with no loa_encrypted block, or with one that does not verify
// against OneAddress's key, is refused. **Default on (24 Oct 2026).** It used
// to be on only when WithLoaPublicKey was set, so a receiver configured with a
// webhook secret and nothing else accepted any dispatch that secret signed.
// With it on, a dispatch also needs a consent proof signed by OneAddress's LOA
// key, which the webhook secret cannot produce.
//
// Pass false to opt out. The handler then logs ONCE per process that consent
// is unverified, so the choice is visible, and with no key pinned leaves the
// decrypted LOA unverified for you to check. A proof that IS present is still
// decrypted and bound either way, and a present proof that fails is always
// refused.
func (h *Handler) WithRequireLoa(require bool) *Handler {
	h.requireLoa = &require
	return h
}

// WithLoaPublicKeyBaseURL sets where the LOA key is fetched from when none is
// pinned (default https://oneaddress.io). The host must be oneaddress.io or
// app.oneaddress.io and the scheme https; anything else PANICS at
// construction, as WithToleranceSecs does, because the key decides what a
// consent signature is checked against.
func (h *Handler) WithLoaPublicKeyBaseURL(baseURL string) *Handler {
	if _, err := resolveLoaKeyOrigin(baseURL); err != nil {
		panic(err.Error())
	}
	h.loaKeyBaseURL = baseURL
	return h
}

// loaRequired resolves the requireLoa default: on unless explicitly off.
func (h *Handler) loaRequired() bool {
	if h.requireLoa != nil {
		return *h.requireLoa
	}
	return true
}

// loaKey is the key every LOA is verified against: the pinned one, else (with
// requireLoa on) the published one, fetched and cached. "" with a nil error
// only when the partner opted out and pinned nothing.
func (h *Handler) loaKey() (string, error) {
	if h.loaPublicKeyPem != "" {
		return h.loaPublicKeyPem, nil
	}
	if !h.loaRequired() {
		return "", nil
	}
	return CachedLoaPublicKey(h.loaKeyBaseURL)
}

// enforceLoaPresence is the presence half of the LOA check. It runs on both
// decrypt paths BEFORE the envelope is opened, so a stripped consent block is
// refused without doing the work. Returns a non-nil body to refuse with.
func (h *Handler) enforceLoaPresence(parsed map[string]any) map[string]any {
	if _, ok := parsed["loa_encrypted"].(map[string]any); ok {
		return nil
	}
	if h.loaRequired() {
		return refuse500("loa_missing", "dispatch carries no loa_encrypted and requireLoa is on: refusing to apply an update whose consent proof is missing")
	}
	if warnedConsentUnverified.CompareAndSwap(false, true) {
		log.Printf("[OneAddress SDK] a dispatch arrived with no loa_encrypted and requireLoa is off, so consent for this update is UNVERIFIED. Leave WithRequireLoa at its default (on) to refuse such dispatches. Logged once per process.")
	}
	return nil
}

// openLoa decrypts, verifies and binds the loa_encrypted block, when present.
//
// Absent is (nil, "", nil): enforceLoaPresence has already decided whether
// that is acceptable. Present but failing to decrypt, failing to verify under
// the configured key, or naming a different update_uid from the envelope is a
// refusal. A consent proof that arrived and could not be checked is never
// dropped while the update applies.
func (h *Handler) openLoa(parsed map[string]any, partnerID, envelopeUpdateUID string, v2 loaV2Inputs) (*OneAddressD5LOA, string, map[string]any) {
	m, ok := parsed["loa_encrypted"].(map[string]any)
	if !ok {
		return nil, "", nil
	}
	var le LoaEncrypted
	b, err := json.Marshal(m)
	if err == nil {
		err = json.Unmarshal(b, &le)
	}
	var loa *OneAddressD5LOA
	if err == nil {
		if h.keyOps != nil {
			loa, err = DecryptLoaEncryptedWith(le, h.keyOps, partnerID)
		} else {
			loa, err = DecryptLoaEncrypted(le, h.privateKeyPKCS8B64, partnerID)
		}
	}
	if err != nil {
		log.Printf("[OneAddress SDK] loa_encrypted did not decrypt: %v", err)
		return nil, "", refuse500("loa_decrypt_failed", "the loa_encrypted block did not decrypt: refusing to apply an update whose consent proof cannot be read")
	}
	loaKey, err := h.loaKey()
	if err != nil {
		return nil, "", refuse500("loa_key_unavailable", err.Error())
	}
	if loaKey != "" && !VerifyD5LOA(*loa, loaKey) {
		return nil, "", refuse500("loa_signature_invalid", "D5 LOA signature verification failed")
	}
	if err := assertLoaBoundToEnvelope(*loa, envelopeUpdateUID); err != nil {
		return nil, "", refuse500("loa_update_mismatch", err.Error())
	}
	// v2 (24 Oct 2026): signed for THIS recipient, beside THIS envelope, for
	// THIS body's update, naming the person the envelope names. The bindings
	// run with or without the key, as the binding above does.
	if HasLoaV2(*loa) {
		expected := h.partnerID
		if expected == "" {
			expected = partnerID
		}
		if code := CheckLoaV2(*loa, LoaV2Context{
			PartnerID:            expected,
			UpdateID:             parsed["update_id"],
			Envelope:             v2.envelope,
			EnvelopeVerifiedName: v2.name,
			PublicKeyPem:         loaKey,
		}); code != "" {
			return nil, "", refuse500(code, errLoaV2(code))
		}
	}
	return loa, D5LoaRef(*loa), nil
}

// assertLoaBoundToEnvelope checks that the consent proof and the envelope are
// about the same update. A genuine, correctly signed LOA for update A placed
// beside the envelope of update B would otherwise verify, so a relay holding
// one real consent could reuse it. Older dispatches lack update_uid on one
// side or the other and are let through: the check is a binding, not a
// requirement. Mirrors assertLoaBoundToEnvelope in the TypeScript SDK.
func assertLoaBoundToEnvelope(loa OneAddressD5LOA, envelopeUpdateUID string) error {
	if loa.UpdateUID == "" || envelopeUpdateUID == "" {
		return nil
	}
	if loa.UpdateUID != envelopeUpdateUID {
		return fmt.Errorf("D5 LOA is for a different update than the envelope it arrived with (update_uid mismatch); refusing rather than applying an address under someone else's consent")
	}
	return nil
}

// requireContactValue refuses a declared contact kind that carries no value.
// The envelope says the update concerns a phone number and there is none:
// that is a decryption or schema fault, exactly as a missing street is.
func requireContactValue(kind, value string) error {
	if value == "" {
		return fmt.Errorf("decrypted envelope declares update_types %q but carries no new_%s", kind, kind)
	}
	return nil
}

// WithKeyID names the single private key this handler holds (the key_id shown in
// the Partner Portal), making key rotations seamless. During a rotation
// OneAddress briefly sends the SAME update once per key you are crossing between,
// each copy naming the others in crossover_key_ids. When set, a D5 copy whose
// session_key_share.key_id is not this key is skip-acked (200 {ok, skipped,
// crossover}) iff crossover_key_ids names this key — a copy sealed to YOUR key is
// then guaranteed to arrive too. A lone dispatch to a key you do not hold that
// names no such sibling still errors, so a real misconfiguration is never
// silently swallowed. Unset ⇒ unchanged behaviour (a wrong-key copy 500s and
// OneAddress retries).
func (h *Handler) WithKeyID(keyID string) *Handler {
	h.keyID = keyID
	return h
}

// WithPartnerID sets this receiver's partner UUID. Optional. When set, a v2
// LOA (24 Oct 2026) must have been signed for exactly this id; otherwise it is
// compared with the HMAC-signed body's partner_id, which every decrypt step
// already uses. Setting it is the stronger check.
func (h *Handler) WithPartnerID(partnerID string) *Handler {
	h.partnerID = partnerID
	return h
}

// loaV2Inputs is what openLoa needs beyond the LOA to check a v2 one: the
// envelope as received and the name the decrypted envelope carries.
type loaV2Inputs struct {
	envelope any
	name     string
}

// Handle processes a raw webhook body and headers, returning an HTTP status code
// and a response body map.
//
// headers keys should be lower-cased (the function also handles mixed-case).
func (h *Handler) Handle(rawBody string, headers map[string]string) (statusCode int, body map[string]any) {
	// Normalise headers to lowercase
	lower := make(map[string]string, len(headers))
	for k, v := range headers {
		lower[strings.ToLower(k)] = v
	}

	timestamp := lower["x-oneaddress-timestamp"]
	signature := lower["x-oneaddress-signature"]

	// ── Timestamp freshness ────────────────────────────────────────────────
	if !IsFreshTimestamp(timestamp, h.toleranceSecs) {
		return 400, map[string]any{"error": "Stale timestamp"}
	}

	// ── Signature verification (with rotation grace window) ─────────────────
	// A handler built with an empty secret is misconfigured: refuse every
	// request loudly rather than answer as if signatures were being checked.
	if h.webhookSecret == "" {
		return 500, map[string]any{"error": "webhook secret not configured"}
	}
	// The secret that matched is kept: the connection-verification commitment
	// on an address.test reply is keyed with it.
	signingSecret, ok := MatchingWebhookSecret(rawBody, timestamp, signature, h.webhookSecret, h.previousSecret, h.graceUntil)
	if !ok {
		return 401, map[string]any{"error": "Invalid signature"}
	}

	// Every response issued AFTER the signature verified carries the
	// capability declaration, and none before: accepted_update_types is
	// discovery data for the conformance run and the relay, and a caller who
	// has not proved knowledge of the signing secret is told nothing about this
	// receiver.
	status, body := h.handleVerified(rawBody, lower, timestamp, signingSecret)
	body["accepted_update_types"] = h.declaredKinds()
	return status, body
}

// handleVerified is everything Handle does once the signature has verified.
// signingSecret is the webhook secret that verified the request.
func (h *Handler) handleVerified(rawBody string, lower map[string]string, timestamp, signingSecret string) (statusCode int, body map[string]any) {
	headerDispatchID := lower["x-oneaddress-dispatch"]

	// ── Parse body ─────────────────────────────────────────────────────────
	var parsed map[string]any
	if err := json.Unmarshal([]byte(rawBody), &parsed); err != nil {
		return 400, map[string]any{"error": "Invalid JSON"}
	}

	// The dispatch id from the SIGNED body when the sender put it there, never
	// the unsigned header alone, and a header that disagrees with the body is
	// refused (matching the drop-in receiver). Otherwise a captured, validly
	// signed request replayed with a different header dodges the idempotency
	// claim and confirms under an id the sender never used.
	bodyDispatchID, _ := parsed["dispatch_id"].(string)
	if bodyDispatchID != "" && headerDispatchID != "" && bodyDispatchID != headerDispatchID {
		return 400, map[string]any{"error": "dispatch_id_mismatch"}
	}
	// Every sender writes the id into a D5 body before signing it, so a D5
	// body with the id in the header alone is a signed body re-sent under an
	// id it never carried.
	if headerDispatchID != "" && bodyDispatchID == "" && isD5Body(parsed) {
		return 400, map[string]any{"error": "dispatch_id_unsigned"}
	}
	dispatchID := bodyDispatchID
	if dispatchID == "" {
		dispatchID = headerDispatchID
	}

	eventType, _ := parsed["event"].(string)
	partnerID, _ := parsed["partner_id"].(string)
	tsInt, _ := strconv.ParseInt(timestamp, 10, 64)

	// ── Key-crossover skip ───────────────────────────────────────────────────
	// A rotation sibling copy sealed to a key we do not hold, whose
	// crossover_key_ids names OUR key (so our own copy is guaranteed to arrive).
	// Skip-and-ack it. Runs BEFORE the idempotency guard so a skipped copy records
	// nothing and never blocks the copy we can actually decrypt.
	if isCrossoverSiblingToSkip(parsed, h.keyID) {
		return 200, map[string]any{"ok": true, "skipped": true, "crossover": true}
	}

	// ── Idempotency guard ────────────────────────────────────────────────────
	// An atomic store is asked once; a delivery arriving while another of the
	// same dispatch is still running is told to come back rather than
	// processed beside it. Every exit after a claim that did not complete
	// gives the claim back (the defer below), so the retry of a FAILED attempt
	// runs at once.
	atomicStore, isAtomic := h.idempotency.(AtomicIdempotencyStore)
	claimed, completed := false, false
	if dispatchID != "" && isAtomic {
		switch atomicStore.Claim(dispatchID) {
		case ClaimDuplicate:
			return 200, map[string]any{"ok": true, "duplicate": true}
		case ClaimInProgress:
			return 503, map[string]any{
				"error":       "dispatch_in_progress",
				"detail":      "Another delivery of this dispatch is being processed. Retry later.",
				"retry_after": InProgressRetryAfterSecs,
			}
		}
		claimed = true
		defer func() {
			if claimed && !completed {
				atomicStore.Release(dispatchID)
			}
		}()
	} else if dispatchID != "" && h.idempotency != nil && h.idempotency.Has(dispatchID) {
		return 200, map[string]any{"ok": true, "duplicate": true}
	}

	// ── One update applies once (10 Dec 2026) ────────────────────────────────
	// The dispatch id is fresh on every send, so it cannot tell a replay of a
	// validly signed update under a new id from a new update. The update id is
	// in the signed body and stable across retries and crossover copies, so it
	// is claimed in the same store beside the dispatch id.
	updateKey := UpdateIdempotencyKey(parsed)
	updateClaimed := false
	if updateKey != "" && h.idempotency != nil {
		if isAtomic {
			switch atomicStore.Claim(updateKey) {
			case ClaimDuplicate:
				h.releaseDispatchClaim(atomicStore, dispatchID, &claimed)
				return 200, map[string]any{"ok": true, "duplicate": true}
			case ClaimInProgress:
				h.releaseDispatchClaim(atomicStore, dispatchID, &claimed)
				return 503, map[string]any{
					"error":       "dispatch_in_progress",
					"detail":      "Another delivery of this update is being processed. Retry later.",
					"retry_after": InProgressRetryAfterSecs,
				}
			}
			updateClaimed = true
			defer func() {
				if updateClaimed && !completed {
					atomicStore.Release(updateKey)
				}
			}()
		} else if h.idempotency.Has(updateKey) {
			return 200, map[string]any{"ok": true, "duplicate": true}
		}
	}
	markSeen := func() {
		// Set before the store call: once the callback has run the claim is
		// never released, or the next delivery would apply it again at once.
		completed = true
		if h.idempotency == nil {
			return
		}
		if updateKey != "" {
			if updateClaimed {
				atomicStore.Complete(updateKey)
			} else {
				h.idempotency.Set(updateKey)
			}
		}
		if dispatchID == "" {
			return
		}
		if claimed {
			atomicStore.Complete(dispatchID)
			return
		}
		h.idempotency.Set(dispatchID)
	}

	version := ""
	if v, ok := parsed["oneaddress_version"].(string); ok {
		version = v
	} else if v, ok := parsed["version"].(string); ok {
		version = v
	}
	id, _ := parsed["id"].(string)
	custRaw, _ := parsed["customer"].(map[string]any)

	// ── account.verify — pre-payment existence check ─────────────────────────
	if eventType == "account.verify" {
		if h.onAccountVerify == nil {
			return 200, map[string]any{"ok": true, "skipped": true}
		}
		// customer_encrypted ({ name, known_names, account_number }) is sealed
		// to this recipient's key in one of two shapes. An ECDH key gets the
		// legacy single blob; an RSA-OAEP or X-Wing key gets the session shape
		// loa_encrypted uses, which a delegate can also open. Fall back to the
		// cleartext block only for dispatches that pre-date encryption.
		customer := customerFromMap(custRaw)
		if sealed, ok := parsed["customer_encrypted"].(map[string]any); ok && isSessionSealed(sealed) {
			share, err := sessionKeyShareFromAny(sealed["session_key_share"])
			if err != nil {
				return 400, map[string]any{"error": "Invalid customer_encrypted payload"}
			}
			envelope, _ := sealed["session_envelope"].(string)
			// Plaintext, not SessionData: the sealed document is a customer block.
			plaintext, err := h.decryptSessionPlaintext(share, envelope, partnerID)
			var dec map[string]any
			if err == nil {
				err = json.Unmarshal(plaintext, &dec)
			}
			if err != nil {
				log.Printf("[OneAddress SDK] account.verify decryption failed: %v", err)
				return 500, map[string]any{"error": "account.verify decryption failed"}
			}
			customer = customerFromMap(dec)
		} else if encRaw, ok := parsed["customer_encrypted"]; ok && encRaw != nil {
			encBytes, err := json.Marshal(encRaw)
			if err != nil {
				return 500, map[string]any{"error": "Failed to re-marshal customer_encrypted"}
			}
			var encPayload EncryptedPayload
			if err = json.Unmarshal(encBytes, &encPayload); err != nil {
				return 400, map[string]any{"error": "Invalid customer_encrypted payload"}
			}
			dec, err := h.decryptLegacy("account.verify decryption", encPayload, partnerID)
			if err != nil && h.keyOps != nil {
				// Not transient, and the text names our own configuration.
				return 500, map[string]any{"error": err.Error()}
			}
			if err != nil {
				log.Printf("[OneAddress SDK] account.verify decryption failed: %v", err)
				return 500, map[string]any{"error": "account.verify decryption failed"}
			}
			customer = customerFromMap(dec)
		}
		userID, _ := parsed["user_id"].(string)
		event := AccountVerifyEvent{
			Event:      eventType,
			Version:    version,
			ID:         id,
			PartnerID:  partnerID,
			DispatchID: dispatchID,
			Timestamp:  tsInt,
			UserID:     userID,
			Customer:   customer,
			Raw:        parsed,
		}
		result, err := h.onAccountVerify(event)
		if err != nil {
			return 500, internalHandlerError(err)
		}
		markSeen()
		return 200, mergeOK(result)
	}

	// ── address.updated (D5 session path) ────────────────────────────────────
	//
	// Post-PR-#574 dispatches carry a per-partner `session_envelope` +
	// `session_key_share` instead of the legacy single `address_encrypted` blob,
	// and an encrypted `loa_encrypted` instead of a cleartext letter_of_authority
	// + customer block. Identity (name / account_number / known_names) is derived
	// ONLY from the decrypted SessionData — never from a cleartext wire field.
	//
	// Both address.updated and contact.updated are deliveries and both reach
	// onUpdate. contact.updated is what the relay sends for a dispatch carrying
	// no address (a phone-only or email-only change); it has been on the wire
	// since 14 Aug 2026 and every build of this SDK before the declaration
	// acknowledged it as an UNKNOWN event: 200, skipped, and the consumer's new
	// number on the floor.
	if (eventType == "address.updated" || eventType == "contact.updated") && isD5Body(parsed) {
		// Presence of the consent proof is checked before anything is decrypted.
		if refusal := h.enforceLoaPresence(parsed); refusal != nil {
			return 500, refusal
		}
		event, status, errBody := h.buildD5UpdateEvent(parsed, eventType, partnerID, version, id, dispatchID, tsInt)
		if errBody != nil {
			return status, errBody
		}


		// ── Capability enforcement ──────────────────────────────────────────
		// Refused BEFORE onUpdate, and WITHOUT marking the dispatch seen.
		// Acknowledging a kind this code never declared would look identical to
		// success on both sides while the consumer has already paid; leaving the
		// dispatch unmarked means a retry after the operator widens the
		// declaration is reprocessed rather than dismissed as a duplicate.
		accepted := map[string]bool{}
		for _, k := range h.declaredKinds() {
			accepted[k] = true
		}
		var notAccepted []string
		for _, k := range event.UpdateTypes {
			if !accepted[k] {
				notAccepted = append(notAccepted, k)
			}
		}
		if len(notAccepted) > 0 {
			return 422, map[string]any{
				"ok":           false,
				"error":        "update_type_not_accepted",
				"update_types": notAccepted,
				"detail": "This receiver declares accepted_update_types " + strings.Join(h.declaredKinds(), ",") +
					" and the dispatch carries " + strings.Join(event.UpdateTypes, ",") +
					". Nothing was processed. Widen WithAcceptedUpdateTypes once onUpdate stores the new kind, then re-run conformance.",
			}
		}

		if err := h.onUpdate(*event); err != nil {
			return 500, internalHandlerError(err)
		}
		markSeen()
		return 200, map[string]any{"ok": true}
	}

	// contact.updated has no legacy shape: the contact fields exist only inside
	// the D5 session envelope.
	if eventType == "contact.updated" {
		return 400, map[string]any{
			"ok":     false,
			"error":  "missing_session_envelope",
			"detail": "contact.updated requires session_envelope + session_key_share",
		}
	}

	// ── Dispatch (legacy single-blob path) ───────────────────────────────────
	if eventType == "address.updated" || eventType == "address.verify" {
		// The legacy update path is held to the same consent rule as D5, and
		// checked before anything is decrypted. address.verify carries no
		// loa_encrypted and is not an update.
		if eventType == "address.updated" {
			if refusal := h.enforceLoaPresence(parsed); refusal != nil {
				return 500, refusal
			}
		}
		encRaw, ok := parsed["address_encrypted"]
		if !ok || encRaw == nil {
			return 200, map[string]any{"ok": true, "note": "No encrypted payload"}
		}

		encBytes, err := json.Marshal(encRaw)
		if err != nil {
			return 500, map[string]any{"error": "Failed to re-marshal encrypted payload"}
		}
		var encPayload EncryptedPayload
		if err = json.Unmarshal(encBytes, &encPayload); err != nil {
			return 400, map[string]any{"error": "Invalid encrypted payload"}
		}

		rawAddress, err := h.decryptLegacy("legacy address_encrypted decryption", encPayload, partnerID)
		if err != nil && h.keyOps != nil {
			// Not transient: name the configuration, as the TS SDK does.
			return 500, map[string]any{"error": err.Error()}
		}
		if err != nil {
			// Return 500 so OneAddress retries — a decrypt failure is often
			// transient (key not yet propagated, key store briefly unavailable),
			// and a 200 here would make a transient fault a permanent
			// non-delivery. Unified with the TS/Java/C# SDKs; the
			// confirmation-tracking + auto-refund model is the backstop for a
			// genuinely-unrecoverable key mismatch.
			return 500, map[string]any{"error": "Decryption failed"}
		}

		// A decrypted legacy payload always carries an address; one missing a
		// required field is a decryption or schema fault, refused (500, so
		// OneAddress retries) rather than delivered with a hole in it.
		if err := ValidateAddress(rawAddress); err != nil {
			return 500, refuse500("invalid_decrypted_payload", err.Error())
		}

		// Build typed address
		addr := Address{
			Street:    stringFromMap(rawAddress, "street"),
			Suburb:    stringFromMap(rawAddress, "suburb"),
			State:     stringFromMap(rawAddress, "state"),
			Postcode:  stringFromMap(rawAddress, "postcode"),
			Country:   stringFromMap(rawAddress, "country"),
			UpdatedAt: stringFromMap(rawAddress, "updated_at"),
		}

		if version == "" {
			version = "1"
		}

		// Identity source differs by event:
		//   - Legacy address.updated: name / account / known_names live INSIDE the
		//     decrypted AddressPayload (fullName / accountReference / knownNames),
		//     never on a cleartext wire block. Mirrors the TS legacy updated path.
		//   - address.verify: OneAddress STILL sends the cleartext customer block
		//     (out of scope of the D5 identity-hiding mandate) — keep it untouched.
		var customer Customer
		if eventType == "address.updated" {
			customer = customerFromDecryptedPayload(rawAddress)
		} else {
			customer = customerFromMap(custRaw)
		}

		event := UpdateEvent{
			Event:          eventType,
			Version:        version,
			ID:             id,
			PartnerID:      partnerID,
			DispatchID:     dispatchID,
			Timestamp:      tsInt,
			Customer:       customer,
			Address:        addr,
			UpdateTypes:    []string{"address"},
			Raw:            rawAddress,
			LOA:            mapFromAny(parsed["loa"]),
			IDVerification: idVerificationFromAny(parsed["id_verification"]),
		}

		// Legacy address.updated may still carry an encrypted loa_encrypted block
		// (consent moved behind encryption even on the single-blob path).
		if eventType == "address.updated" {
			// The legacy blob predates update_uid on the envelope side, so the
			// binding is a no-op for every legacy dispatch that exists; it is
			// here so the two paths cannot drift apart.
			loa, ref, refusal := h.openLoa(parsed, partnerID, stringFromMap(rawAddress, "update_uid"),
				loaV2Inputs{envelope: encRaw, name: stringFromMap(rawAddress, "fullName")})
			if refusal != nil {
				return 500, refusal
			}
			event.D5LOA = loa
			event.LoaRef = ref
			if loa != nil && HasLoaV2(*loa) {
				// The SIGNED aliases, consumer-typed and kept apart from the
				// verified name, re-checked by the shared rule. The envelope's
				// known names are not used for a v2 LOA.
				event.Customer.KnownNames = TypedAliasesOf(*loa)
			}
			if err = h.onUpdate(event); err != nil {
				return 500, internalHandlerError(err)
			}
			markSeen()
			return 200, map[string]any{"ok": true}
		}

		// address.verify
		if h.onVerify != nil {
			result, err := h.onVerify(event)
			if err != nil {
				return 500, internalHandlerError(err)
			}
			markSeen()
			// OneAddress ingests the outcome from this callback, not from the
			// 200 below, so without it the verify batch just times out.
			h.reportVerifyResult(parsed, partnerID, result)
			return 200, mergeOK(result)
		}
		return 200, map[string]any{"ok": true}
	}

	// ── Connection verification / stress test ───────────────────────────────
	//
	// address.test and address.test-dispatch are structurally the same: a full
	// D5 envelope carrying fabricated data, plus index / total /
	// verification_id. Decrypted exactly like a real dispatch and handed to
	// onTest, NEVER onUpdate. verification: true is the proof-of-decrypt
	// OneAddress's connection check counts, and it is only reached after the
	// envelope decrypted. Mirrors the TypeScript SDK: with no onTest the event
	// falls through to the unhandled branch below.
	if (eventType == "address.test" || eventType == "address.test-dispatch") && h.onTest != nil {
		return h.handleTest(parsed, eventType, partnerID, tsInt, signingSecret)
	}

	// ── Retraction ──────────────────────────────────────────────────────────
	//
	// No envelope, so nothing is decrypted. Signature, timestamp and dispatch-id
	// binding are already checked, and the idempotency claim covers it under its
	// own retract-<n> id. retracted: true is the acknowledgement OneAddress
	// reads; a 200 without it means received and not acted on.
	if eventType == "update.retracted" && h.onRetraction != nil {
		ev, ok := retractionEventFrom(parsed, partnerID, tsInt, dispatchID)
		if !ok {
			return 400, map[string]any{"error": "malformed_retraction"}
		}
		if err := h.onRetraction(ev); err != nil {
			return 500, internalHandlerError(err)
		}
		markSeen()
		return 200, map[string]any{"ok": true, "retracted": true}
	}
	if eventType == "update.retracted" {
		return 200, map[string]any{"ok": true, "skipped": true, "event": eventType, "missing_callback": "WithRetraction"}
	}

	// Unknown event — acknowledge without erroring (forward compatibility)
	return 200, map[string]any{"ok": true, "skipped": true}
}

// retractionEventFrom validates and reads an update.retracted body.
func retractionEventFrom(parsed map[string]any, partnerID string, tsInt int64, dispatchID string) (RetractionEvent, bool) {
	ev := RetractionEvent{Event: "update.retracted", PartnerID: partnerID, Timestamp: tsInt, DispatchID: dispatchID, Raw: parsed}
	if v, ok := parsed["oneaddress_version"].(string); ok {
		ev.Version = v
	}
	action, _ := parsed["action"].(string)
	reason, _ := parsed["reason"].(string)
	if action != "disregard" {
		return ev, false
	}
	known := false
	for _, r := range RetractionReasons {
		if r == reason {
			known = true
		}
	}
	if !known {
		return ev, false
	}
	retracts, ok := parsed["retracts"].(map[string]any)
	if !ok {
		return ev, false
	}
	rd, _ := retracts["dispatch_id"].(string)
	if rd == "" {
		return ev, false
	}
	switch u := retracts["update_id"].(type) {
	case nil:
		if _, present := retracts["update_id"]; !present {
			return ev, false
		}
	case float64:
		if u != math.Trunc(u) || u < 0 || u > 1<<53 {
			return ev, false
		}
		ev.RetractsUpdateID, ev.HasRetractsUpdateID = int64(u), true
	default:
		return ev, false
	}
	ev.Action, ev.Reason, ev.RetractsDispatchID = action, reason, rd
	return ev, true
}

// handleTest decrypts and routes an address.test / address.test-dispatch record.
func (h *Handler) handleTest(parsed map[string]any, eventType, partnerID string, tsInt int64, signingSecret string) (int, map[string]any) {
	if !isD5Body(parsed) {
		return 400, map[string]any{"error": "a test dispatch requires a session envelope"}
	}
	share, err := sessionKeyShareFromAny(parsed["session_key_share"])
	if err != nil {
		return 400, map[string]any{"error": "Invalid session_key_share"}
	}
	envelope, _ := parsed["session_envelope"].(string)
	// Decrypted once to plaintext, then read twice: into SessionData for the
	// callback, and as a raw map for the commitment, which covers the fields
	// exactly as sealed rather than as typed or formatted here.
	plaintext, err := h.decryptSessionPlaintext(share, envelope, partnerID)
	data, err := unmarshalSessionData(plaintext, err)
	var rawSession map[string]any
	if err == nil {
		err = json.Unmarshal(plaintext, &rawSession)
	}
	if err != nil {
		// Same answer as a real dispatch's decrypt failure, and never
		// verification: true.
		return 500, map[string]any{"error": "Decryption failed"}
	}
	// A test record is always address-shaped. One without an address is a
	// fabrication fault upstream, not a contact-only update.
	if data.NewAddress == nil {
		return 500, map[string]any{"error": "test record carries no address"}
	}
	ev := TestEvent{
		Event:     eventType,
		PartnerID: partnerID,
		Timestamp: tsInt,
		Customer:  customerFromSessionData(data),
		Address: Address{
			Street:    data.NewAddress.Street,
			Suburb:    data.NewAddress.Suburb,
			State:     data.NewAddress.State,
			Postcode:  data.NewAddress.Postcode,
			Country:   data.NewAddress.Country,
			UpdatedAt: data.DispatchTimestamp,
		},
		Raw: sessionDataToMap(data),
	}
	if n, ok := parsed["index"].(float64); ok {
		ev.Index, ev.HasIndex = int(n), true
	}
	if n, ok := parsed["total"].(float64); ok {
		ev.Total = int(n)
	}
	ev.VerificationID, _ = parsed["verification_id"].(string)
	// A test that asks for a commitment must be answering its own record.
	// Without this, a real customer's envelope wrapped in a test body would
	// come back with an HMAC over the decrypted name and address.
	if ev.VerificationID != "" {
		if sealedFor, _ := rawSession["test_verification_id"].(string); sealedFor != ev.VerificationID {
			return 422, map[string]any{
				"error":  "test_envelope_unbound",
				"detail": "the envelope was not sealed for this test (test_verification_id)",
			}
		}
	}
	if err := h.onTest(ev); err != nil {
		return 500, internalHandlerError(err)
	}
	reply := map[string]any{"ok": true, "test": true, "verification": true}
	if ev.HasIndex {
		reply["index"] = ev.Index
	}
	// verification: true says this line was reached, which is only after the
	// envelope decrypted, but on its own it is a claim anyone can make. An
	// indexed record also carries the commitment (3 Nov 2026): an HMAC under
	// the secret that verified this request over the DECRYPTED name and
	// address, bound to the verification id and index, which OneAddress
	// recomputes over the record it sent.
	if n, ok := parsed["index"].(float64); ok && n > 0 && n <= 1<<53 && n == math.Trunc(n) && ev.VerificationID != "" {
		commitment, cerr := ComputeVerificationCommitment(signingSecret, ev.VerificationID, int(n), commitmentRecordFromSession(rawSession))
		if cerr == nil {
			reply[VerificationCommitmentField] = commitment
		}
	}
	return 200, reply
}

// customerFromMap builds a Customer from the cleartext customer block,
// including the optional known_names + account_number fields.
func customerFromMap(m map[string]any) Customer {
	return Customer{
		Email:         stringFromMap(m, "email"),
		Name:          stringFromMap(m, "name"),
		KnownNames:    stringSliceFromMap(m, "known_names"),
		AccountNumber: stringFromMap(m, "account_number"),
	}
}

// customerFromDecryptedPayload builds a Customer from the LEGACY address.updated
// decrypted AddressPayload, where identity fields travel inside the ciphertext
// (fullName / accountReference / knownNames). Email is never carried here — match
// on name / known_names / account_number. Mirrors the TS legacy updated path.
func customerFromDecryptedPayload(m map[string]any) Customer {
	return Customer{
		Email:         "",
		Name:          stringFromMap(m, "fullName"),
		KnownNames:    stringSliceFromMap(m, "knownNames"),
		AccountNumber: stringFromMap(m, "accountReference"),
	}
}

// customerFromSessionData builds a Customer from a decrypted D5 SessionData.
// Identity comes ONLY from the envelope now — never a cleartext wire field.
func customerFromSessionData(d *SessionData) Customer {
	return Customer{
		Email:         "",
		Name:          d.VerifiedName,
		KnownNames:    d.KnownNames,
		AccountNumber: d.AccountNumber,
	}
}

// isD5Body reports whether a parsed webhook body is a D5 dispatch — i.e. it
// carries a per-partner session envelope (session_envelope string +
// session_key_share object) rather than the legacy address_encrypted blob.
func isD5Body(parsed map[string]any) bool {
	env, ok := parsed["session_envelope"].(string)
	if !ok || env == "" {
		return false
	}
	_, ok = parsed["session_key_share"].(map[string]any)
	return ok
}

// releaseDispatchClaim gives back a dispatch claim this delivery took but will
// not complete, because the update it carries was already claimed.
func (h *Handler) releaseDispatchClaim(store AtomicIdempotencyStore, dispatchID string, claimed *bool) {
	if *claimed && dispatchID != "" {
		store.Release(dispatchID)
	}
	*claimed = false
}

// UpdateIdempotencyKey is the idempotency key for the UPDATE a delivery
// carries, beside its dispatch id: "update:<update_id>:<sha256 of
// session_envelope>" for an address.updated or contact.updated D5 body, ""
// for anything else.
//
// The envelope hash is part of the key because update_id names the
// customer's update, not the account: a customer with two accounts at one
// partner gets two dispatches with the same update_id and a separate
// envelope each. A resend of one dispatch carries the same envelope.
func UpdateIdempotencyKey(parsed map[string]any) string {
	event, _ := parsed["event"].(string)
	if event != "address.updated" && event != "contact.updated" {
		return ""
	}
	envelope, ok := parsed["session_envelope"].(string)
	if !ok {
		return ""
	}
	var ref string
	switch id := parsed["update_id"].(type) {
	case float64:
		if id == math.Trunc(id) && math.Abs(id) <= 1<<53-1 {
			ref = strconv.FormatInt(int64(id), 10)
		}
	case string:
		ref = id
	}
	if ref == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(envelope))
	return "update:" + ref + ":" + hex.EncodeToString(sum[:])
}

// BodyUpdateTypes reads the kinds the signed body says the relay sent. Absent
// means address only, the shape before the field existed. ok is false for a
// value that is not a list of known kinds, which the handler refuses.
func BodyUpdateTypes(value any, present bool) (kinds []string, ok bool) {
	if !present {
		return []string{"address"}, true
	}
	list, isList := value.([]any)
	if !isList {
		return nil, false
	}
	names := make([]string, 0, len(list))
	for _, v := range list {
		name, isString := v.(string)
		if !isString {
			return nil, false
		}
		names = append(names, name)
	}
	return readUpdateTypes(names)
}

// updateTypesBeyondBody returns the kinds in the envelope that the body does
// not list. Empty when the body covers the envelope.
func updateTypesBeyondBody(envelope, body []string) []string {
	var beyond []string
	for _, k := range envelope {
		found := false
		for _, b := range body {
			if b == k {
				found = true
				break
			}
		}
		if !found {
			beyond = append(beyond, k)
		}
	}
	return beyond
}

// isSessionSealed reports whether a sealed blob (customer_encrypted) is in the
// session shape rather than the legacy single-blob shape. Mirrors the
// TypeScript SDK's isSessionSealed: any string envelope and an object share.
func isSessionSealed(v map[string]any) bool {
	if _, ok := v["session_envelope"].(string); !ok {
		return false
	}
	_, ok := v["session_key_share"].(map[string]any)
	return ok
}

// isCrossoverSiblingToSkip reports whether this is a key-crossover sibling copy
// the handler should skip-and-ack rather than attempt to decrypt (which would
// fail — it is sealed to a key we do not hold). See
// docs/architecture/key-crossover-dual-wrap.md (Option A).
//
// The handler holds ONE private key (keyID). A copy sealed to a different key_id
// is only safe to skip when our own keyID is named among the crossover siblings,
// because then a copy sealed to OUR key is guaranteed to arrive too. Because we
// hold one key, at most one copy is ever decryptable, so nothing needs deduping.
// Conservative: returns false (→ decrypt, error loudly on a wrong key) when keyID
// is unset, the share carries no key_id, the share key_id already matches ours,
// or no sibling marker names us — so a genuinely misconfigured lone dispatch
// stays a visible failure.
func isCrossoverSiblingToSkip(parsed map[string]any, keyID string) bool {
	if keyID == "" || !isD5Body(parsed) {
		return false
	}
	share, _ := parsed["session_key_share"].(map[string]any)
	shareKeyID, _ := share["key_id"].(string)
	if shareKeyID == "" || shareKeyID == keyID {
		return false
	}
	siblings, ok := parsed["crossover_key_ids"].([]any)
	if !ok {
		return false
	}
	for _, s := range siblings {
		if str, ok := s.(string); ok && str == keyID {
			return true
		}
	}
	return false
}

// sessionKeyShareFromAny narrows a parsed JSON value to a SessionKeyShare by
// re-marshalling then unmarshalling into the typed struct.
func sessionKeyShareFromAny(v any) (SessionKeyShare, error) {
	var share SessionKeyShare
	b, err := json.Marshal(v)
	if err != nil {
		return share, err
	}
	if err = json.Unmarshal(b, &share); err != nil {
		return share, err
	}
	return share, nil
}

// buildD5UpdateEvent decrypts a D5 address.updated body — the session envelope
// (address + identity) and, when present, the loa_encrypted block — and assembles
// the UpdateEvent. On a hard error it returns a non-nil errBody + status; on a
// decrypt failure it acknowledges receipt (nil event, 200) to avoid retry storms.
func (h *Handler) buildD5UpdateEvent(parsed map[string]any, eventType, partnerID, version, id, dispatchID string, tsInt int64) (event *UpdateEvent, status int, errBody map[string]any) {
	// A scheduled move may arrive before the customer moves. Refused before
	// decrypting when malformed: an early update with no usable date is the
	// early-charge failure the field exists to prevent.
	bodyDate, bodyHasDate := parsed["effective_date"]
	if bodyHasDate && !IsISODate(bodyDate) {
		return nil, 400, map[string]any{
			"ok":     false,
			"error":  "invalid_effective_date",
			"detail": "effective_date must be a YYYY-MM-DD calendar date. Nothing was processed.",
		}
	}
	share, err := sessionKeyShareFromAny(parsed["session_key_share"])
	if err != nil {
		return nil, 400, map[string]any{"error": "Invalid session_key_share"}
	}
	envelope, _ := parsed["session_envelope"].(string)

	data, err := h.decryptSession(share, envelope, partnerID)
	if err != nil {
		// Return 500 so OneAddress retries — a decrypt failure is often
		// transient. Unified with the TS/Java/C# SDKs (see the legacy path
		// above); confirmation-tracking + auto-refund backstops a permanent
		// key mismatch.
		return nil, 500, map[string]any{"error": "Decryption failed"}
	}

	// What is inside is decided by update_types, read LITERALLY, never by which
	// fields happen to be present. A name this build does not know is refused
	// rather than dropped: a dropped kind is a dispatch that charges the
	// consumer, reports success and delivers less than they asked for.
	kinds, ok := readUpdateTypes(data.UpdateTypes)
	if !ok {
		return nil, 422, map[string]any{
			"ok":     false,
			"error":  "invalid_update_types",
			"detail": "update_types must be a list of " + strings.Join(updateKinds, "|") + ". A name this build does not know was refused rather than dropped. Update the oneaddress Go SDK.",
		}
	}
	// The relay states in the signed body what it charged for and the
	// recipient consented to. It cannot read the envelope, so this is the one
	// place the two meet: an envelope sealing more than the body lists is
	// refused, never narrowed.
	bodyKindsRaw, bodyKindsPresent := parsed["update_types"]
	sentKinds, ok := BodyUpdateTypes(bodyKindsRaw, bodyKindsPresent)
	if !ok {
		return nil, 422, map[string]any{
			"ok":     false,
			"error":  "invalid_update_types",
			"detail": "the body's update_types must be a list of " + strings.Join(updateKinds, "|") + ".",
		}
	}
	if beyond := updateTypesBeyondBody(kinds, sentKinds); len(beyond) > 0 {
		return nil, 422, map[string]any{
			"ok":     false,
			"error":  "update_types_exceed_body",
			"detail": "the envelope carries " + strings.Join(beyond, ", ") + ", which the signed body does not list",
		}
	}
	concerns := func(kind string) bool {
		for _, k := range kinds {
			if k == kind {
				return true
			}
		}
		return false
	}

	updatedAt := data.DispatchTimestamp
	if updatedAt == "" {
		if s, ok := parsed["timestamp"].(string); ok {
			updatedAt = s
		}
	}
	// A declared kind must carry its value. A contact-only envelope genuinely
	// has no address, so an address is required only when update_types names
	// one, and then insisted on: a declared address that is missing is a
	// decryption or schema fault, refused (500, so OneAddress retries) rather
	// than delivered as an update with a hole in it.
	if concerns("address") {
		var raw map[string]any
		if data.NewAddress != nil {
			raw = map[string]any{
				"street":   data.NewAddress.Street,
				"suburb":   data.NewAddress.Suburb,
				"state":    data.NewAddress.State,
				"postcode": data.NewAddress.Postcode,
				"country":  data.NewAddress.Country,
			}
		}
		if err := ValidateAddress(raw); err != nil {
			return nil, 500, refuse500("invalid_decrypted_payload", err.Error())
		}
	}
	if concerns("phone") {
		if err := requireContactValue("phone", data.NewPhone); err != nil {
			return nil, 500, refuse500("invalid_decrypted_payload", err.Error())
		}
	}
	if concerns("email") {
		if err := requireContactValue("email", data.NewEmail); err != nil {
			return nil, 500, refuse500("invalid_decrypted_payload", err.Error())
		}
	}

	// A contact-only update carries no address; the zero Address says so and
	// UpdateTypes says why.
	var addr Address
	if concerns("address") && data.NewAddress != nil {
		addr = Address{
			Street:    data.NewAddress.Street,
			Suburb:    data.NewAddress.Suburb,
			State:     data.NewAddress.State,
			Postcode:  data.NewAddress.Postcode,
			Country:   data.NewAddress.Country,
			UpdatedAt: updatedAt,
		}
	}
	newPhone, newEmail := "", ""
	if concerns("phone") {
		newPhone = data.NewPhone
	}
	if concerns("email") {
		newEmail = data.NewEmail
	}

	if version == "" {
		version = "2.0"
	}

	ev := UpdateEvent{
		Event:          eventType,
		Version:        version,
		ID:             id,
		PartnerID:      partnerID,
		DispatchID:     dispatchID,
		Timestamp:      tsInt,
		Customer:       customerFromSessionData(data),
		Address:        addr,
		UpdateTypes:    kinds,
		NewPhone:       newPhone,
		NewEmail:       newEmail,
		Raw:            sessionDataToMap(data),
		IDVerification: idVerificationFromAny(parsed["id_verification"]),
	}
	// The consumer's browser sealed the move date into the envelope; the body
	// carries it in the clear. A difference, or one copy without the other, is
	// refused like any other binding failure.
	bodyDateStr, _ := bodyDate.(string)
	if (data.EffectiveDate != "" || bodyHasDate) && data.EffectiveDate != bodyDateStr {
		return nil, 500, refuse500("effective_date_mismatch",
			"effective_date in the body ("+bodyDateStr+") does not match the one sealed in the envelope ("+
				data.EffectiveDate+"); refusing rather than applying a date the consumer did not seal")
	}
	ev.EffectiveDate = data.EffectiveDate
	ev.Product = data.Product
	// The consent proof: decrypted, verified when a key is configured, and
	// bound to this envelope's update_uid. A proof that is present and fails
	// any of the three is a refusal, never a silent drop.
	loa, ref, refusal := h.openLoa(parsed, partnerID, data.UpdateUID,
		loaV2Inputs{envelope: envelope, name: data.VerifiedName})
	if refusal != nil {
		return nil, 500, refusal
	}
	// Every LOA has carried v2 since 24 Oct 2026. A v1-only one binds neither
	// this recipient nor this envelope, so it is a captured record being
	// paired with something else.
	if loa != nil && !HasLoaV2(*loa) {
		return nil, 422, map[string]any{
			"ok":     false,
			"error":  "loa_v1_only",
			"detail": "the consent record carries no v2 binding",
		}
	}
	ev.D5LOA = loa
	ev.LoaRef = ref
	if loa != nil && HasLoaV2(*loa) {
		// The SIGNED aliases, consumer-typed and kept apart from the verified
		// name, re-checked by the shared rule. The envelope's known names are
		// not used for a v2 LOA.
		ev.Customer.KnownNames = TypedAliasesOf(*loa)
	}
	return &ev, 200, nil
}

// sessionDataToMap round-trips SessionData back through JSON into a
// map[string]any so UpdateEvent.Raw carries the decrypted envelope contents,
// matching the legacy path where Raw is the decrypted payload map.
func sessionDataToMap(d *SessionData) map[string]any {
	b, err := json.Marshal(d)
	if err != nil {
		return nil
	}
	var m map[string]any
	if err = json.Unmarshal(b, &m); err != nil {
		return nil
	}
	return m
}

// mergeOK returns {"ok": true} merged with any handler-supplied fields.
func mergeOK(result map[string]any) map[string]any {
	out := map[string]any{"ok": true}
	for k, v := range result {
		out[k] = v
	}
	return out
}

// mapFromAny narrows a parsed JSON value to map[string]any, or nil.
func mapFromAny(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// idVerificationFromAny narrows the id_verification block to a typed struct.
func idVerificationFromAny(v any) *IDVerification {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	verified, _ := m["verified"].(bool)
	return &IDVerification{
		VerificationRef: stringFromMap(m, "verification_ref"),
		Method:          stringFromMap(m, "method"),
		VerifiedAt:      stringFromMap(m, "verified_at"),
		CertificateID:   stringFromMap(m, "certificate_id"),
		Verified:        verified,
		Platform:        stringFromMap(m, "platform"),
	}
}

// stringSliceFromMap extracts a []string from a JSON array value.
func stringSliceFromMap(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	arr, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// stringFromMap safely extracts a string value from a map[string]any.
func stringFromMap(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

