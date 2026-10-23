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
//	    body, _ := io.ReadAll(r.Body)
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
	"strconv"
	"strings"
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
}

// AccountVerifyEvent is fired for a pre-payment account-existence check during
// the guest flow. It carries no encrypted address — the partner matches purely
// on the cleartext Customer block (name + known_names + account_number) and
// responds with {status: "match" | "no_match" | "no_account"}.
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
	if !isAllDigits(timestamp) {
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
func VerifyWithGrace(rawBody, timestamp, signature, current string, previous *string, graceUntil *time.Time) bool {
	if VerifySignature(rawBody, signature, timestamp, current) {
		return true
	}
	if previous != nil && graceUntil != nil && time.Now().Before(*graceUntil) {
		return VerifySignature(rawBody, signature, timestamp, *previous)
	}
	return false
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
type IdempotencyStore interface {
	Has(dispatchID string) bool
	Set(dispatchID string)
}

// Handler is a framework-agnostic OneAddress webhook handler.
type Handler struct {
	webhookSecret      string
	privateKeyPKCS8B64 string
	onUpdate           func(UpdateEvent) error
	onVerify           func(UpdateEvent) (map[string]any, error)
	onAccountVerify    func(AccountVerifyEvent) (map[string]any, error)
	onTest             func(TestEvent) error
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
// contact.updated D5 bodies, and loa_encrypted), passed straight through to
// DecryptSessionWith and DecryptLoaEncryptedWith. The legacy single-blob paths
// (address_encrypted, and customer_encrypted on account.verify) derive the AES
// key in-process from the raw key; with a delegate set they are refused with a
// 500 that names the delegate, rather than failing inside a key parse.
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

// WithVerify registers a handler for address.verify events. Return a map merged
// into the 200 response body (e.g. {"match": true}).
func (h *Handler) WithVerify(fn func(UpdateEvent) (map[string]any, error)) *Handler {
	h.onVerify = fn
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
func (h *Handler) WithToleranceSecs(secs int) *Handler {
	h.toleranceSecs = secs
	return h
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
	if !VerifyWithGrace(rawBody, timestamp, signature, h.webhookSecret, h.previousSecret, h.graceUntil) {
		return 401, map[string]any{"error": "Invalid signature"}
	}

	// Every response issued AFTER the signature verified carries the
	// capability declaration, and none before: accepted_update_types is
	// discovery data for the conformance run and the relay, and a caller who
	// has not proved knowledge of the signing secret is told nothing about this
	// receiver.
	status, body := h.handleVerified(rawBody, lower, timestamp)
	body["accepted_update_types"] = h.declaredKinds()
	return status, body
}

// handleVerified is everything Handle does once the signature has verified.
func (h *Handler) handleVerified(rawBody string, lower map[string]string, timestamp string) (statusCode int, body map[string]any) {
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
	if dispatchID != "" && h.idempotency != nil && h.idempotency.Has(dispatchID) {
		return 200, map[string]any{"ok": true, "duplicate": true}
	}
	markSeen := func() {
		if dispatchID != "" && h.idempotency != nil {
			h.idempotency.Set(dispatchID)
		}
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
		// The customer block ({ name, known_names, account_number }) is
		// ECDH-encrypted per partner — same scheme as the address payload.
		// Decrypt it; fall back to the cleartext block only for legacy
		// dispatches that pre-date account.verify encryption.
		customer := customerFromMap(custRaw)
		if encRaw, ok := parsed["customer_encrypted"]; ok && encRaw != nil {
			encBytes, err := json.Marshal(encRaw)
			if err != nil {
				return 500, map[string]any{"error": "Failed to re-marshal customer_encrypted"}
			}
			var encPayload EncryptedPayload
			if err = json.Unmarshal(encBytes, &encPayload); err != nil {
				return 400, map[string]any{"error": "Invalid customer_encrypted payload"}
			}
			dec, err := h.decryptLegacy("account.verify decryption", encPayload, partnerID)
			if err != nil {
				return 500, map[string]any{"error": "account.verify decryption failed: " + err.Error()}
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
			return 500, map[string]any{"error": "Handler error: " + err.Error()}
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
			return 500, map[string]any{"error": "Handler error: " + err.Error()}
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
			if loa, ref, ok := h.decryptLoaIfPresent(parsed, partnerID); ok {
				event.D5LOA = loa
				event.LoaRef = ref
			}
			if err = h.onUpdate(event); err != nil {
				return 500, map[string]any{"error": "Handler error: " + err.Error()}
			}
			markSeen()
			return 200, map[string]any{"ok": true}
		}

		// address.verify
		if h.onVerify != nil {
			result, err := h.onVerify(event)
			if err != nil {
				return 500, map[string]any{"error": "Handler error: " + err.Error()}
			}
			markSeen()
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
		return h.handleTest(parsed, eventType, partnerID, tsInt)
	}

	// Unknown event — acknowledge without erroring (forward compatibility)
	return 200, map[string]any{"ok": true, "skipped": true}
}

// handleTest decrypts and routes an address.test / address.test-dispatch record.
func (h *Handler) handleTest(parsed map[string]any, eventType, partnerID string, tsInt int64) (int, map[string]any) {
	if !isD5Body(parsed) {
		return 400, map[string]any{"error": "a test dispatch requires a session envelope"}
	}
	share, err := sessionKeyShareFromAny(parsed["session_key_share"])
	if err != nil {
		return 400, map[string]any{"error": "Invalid session_key_share"}
	}
	envelope, _ := parsed["session_envelope"].(string)
	data, err := h.decryptSession(share, envelope, partnerID)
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
	if err := h.onTest(ev); err != nil {
		return 500, map[string]any{"error": "Handler error: " + err.Error()}
	}
	reply := map[string]any{"ok": true, "test": true, "verification": true}
	if ev.HasIndex {
		reply["index"] = ev.Index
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

// loaEncryptedFromAny narrows a parsed loa_encrypted value to a typed
// LoaEncrypted. ok is false when the field is absent or not an object.
func loaEncryptedFromAny(v any) (LoaEncrypted, bool) {
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return LoaEncrypted{}, false
	}
	var le LoaEncrypted
	b, err := json.Marshal(m)
	if err != nil {
		return LoaEncrypted{}, false
	}
	if err = json.Unmarshal(b, &le); err != nil {
		return LoaEncrypted{}, false
	}
	return le, true
}

// decryptLoaIfPresent decrypts the loa_encrypted block (if any), returning the
// decrypted D5 LOA and its ref. ok is false when there was no loa_encrypted block
// or it failed to decrypt (the caller acknowledges receipt regardless — a key
// mismatch shouldn't trigger a retry storm).
func (h *Handler) decryptLoaIfPresent(parsed map[string]any, partnerID string) (*OneAddressD5LOA, string, bool) {
	le, ok := loaEncryptedFromAny(parsed["loa_encrypted"])
	if !ok {
		return nil, "", false
	}
	var loa *OneAddressD5LOA
	var err error
	if h.keyOps != nil {
		loa, err = DecryptLoaEncryptedWith(le, h.keyOps, partnerID)
	} else {
		loa, err = DecryptLoaEncrypted(le, h.privateKeyPKCS8B64, partnerID)
	}
	if err != nil {
		return nil, "", false
	}
	return loa, D5LoaRef(*loa), true
}

// buildD5UpdateEvent decrypts a D5 address.updated body — the session envelope
// (address + identity) and, when present, the loa_encrypted block — and assembles
// the UpdateEvent. On a hard error it returns a non-nil errBody + status; on a
// decrypt failure it acknowledges receipt (nil event, 200) to avoid retry storms.
func (h *Handler) buildD5UpdateEvent(parsed map[string]any, eventType, partnerID, version, id, dispatchID string, tsInt int64) (event *UpdateEvent, status int, errBody map[string]any) {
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
	if loa, ref, ok := h.decryptLoaIfPresent(parsed, partnerID); ok {
		ev.D5LOA = loa
		ev.LoaRef = ref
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

