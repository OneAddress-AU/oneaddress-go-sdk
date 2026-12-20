package oneaddress

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"regexp"
	"strings"

	"github.com/cloudflare/circl/kem/xwing"
	gohkdf "golang.org/x/crypto/hkdf"
)

// CurrentVersion is the protocol version this SDK build targets.
const CurrentVersion = "2026.1"

// SupportedVersions lists the protocol versions this SDK build understands.
var SupportedVersions = []string{"2026.1"}

// sessionAlg is the ECDH-ES session_key_share algorithm (the default wrap).
const sessionAlg = "ECDH-ES+HKDF-SHA256+A256GCM"

// rsaSessionAlg is the RSA-OAEP-256 key-transport wrap (for partners whose
// registered KMS/HSM key is RSA rather than EC).
const rsaSessionAlg = "RSA-OAEP-256+A256GCM"

// hybridSessionAlg is the post-quantum hybrid wrap (X-Wing = ML-KEM-768 + X25519,
// draft-connolly-cfrg-xwing-kem). SK_n is protected against "harvest now, decrypt
// later": recovering it requires breaking BOTH ML-KEM-768 and X25519.
const hybridSessionAlg = "MLKEM768X25519+HKDF-SHA256+A256GCM"

const (
	wrapSaltLen  = 32
	wrapIVLen    = 12
	sessionIVLen = 12
	gcmTagLen    = 16
)

// SessionKeyShare is the structured wrap of the per-dispatch session key SK_n
// delivered alongside a session_envelope (D5). key_id routes to the partner
// private key that can unwrap it.
type SessionKeyShare struct {
	KeyID      string `json:"key_id"`
	WrappedKey string `json:"wrapped_key"` // base64url(salt[32] || iv[12] || ct+tag)
	EPK        string `json:"epk"`         // base64url SPKI ephemeral public key
	Alg        string `json:"alg"`         // "ECDH-ES+HKDF-SHA256+A256GCM"
	V          int    `json:"v"`           // 2
}

// SessionAddress is the new address carried inside a D5 session envelope.
type SessionAddress struct {
	Street           string   `json:"street"`
	Suburb           string   `json:"suburb"`
	State            string   `json:"state"`
	Postcode         string   `json:"postcode"`
	Country          string   `json:"country"`
	FullName         string   `json:"fullName,omitempty"`
	PreferredName    string   `json:"preferredName,omitempty"`
	KnownNames       []string `json:"knownNames,omitempty"`
	AccountReference string   `json:"accountReference,omitempty"`
	AddressType      string   `json:"addressType,omitempty"`
}

// SessionData is the decrypted contents of a D5 session envelope.
type SessionData struct {
	V                 int    `json:"v"`
	UpdateUID         string `json:"update_uid,omitempty"`
	DispatchTimestamp string `json:"dispatch_timestamp,omitempty"`
	VerifiedName      string `json:"verified_name"`

	// UpdateTypes says which kinds of detail this envelope concerns:
	// "address", "phone" and/or "email".
	//
	// ABSENT MEANS []string{"address"}. Every envelope written before this
	// field existed carried an address and nothing else, so the absent case is
	// defined to be correct — you do not need to treat it as an error. Use
	// Types() rather than reading this directly.
	//
	// Read this rather than inferring from which fields are populated. The two
	// agree, but only this distinguishes "this update does not concern your
	// record of my phone number" from "it does and the value went missing".
	// The first is routine; the second you should reject.
	UpdateTypes []string `json:"update_types,omitempty"`

	// NewAddress is the new postal address, when this update concerns one.
	//
	// A POINTER SINCE v1.4.0 (11 Aug 2026), and the change is deliberate. It
	// was a value type, so an envelope carrying no address decoded to a struct
	// of empty strings — indistinguishable from an address whose fields were
	// genuinely blank, and impossible to tell from "not part of this update".
	// A nil pointer says the one thing a zero value cannot.
	//
	// You will not receive a nil here unless you have told OneAddress you
	// accept phone or email updates. Acceptance is per-kind and defaults to
	// address-only, so existing integrations are unaffected.
	NewAddress *SessionAddress `json:"new_address,omitempty"`

	// NewPhone is the new telephone number, when this update concerns one.
	// Canonical E.164 ("+61412345678") — never a locally-formatted string, so
	// you can compare it against your own record without re-parsing.
	//
	// OneAddress has verified the consumer holds this number, by sending a
	// one-time code to it, in addition to the identity verification that
	// authorises every dispatch. Those are separate checks and both passed.
	NewPhone string `json:"new_phone,omitempty"`

	// NewEmail is the new email address, when this update concerns one.
	// Lowercased, for the same comparability reason as E.164 above.
	NewEmail string `json:"new_email,omitempty"`

	AccountNumber     string   `json:"account_number"`
	IDVerificationRef string   `json:"id_verification_ref"`
	KnownNames        []string `json:"known_names,omitempty"`
	// EffectiveDate is the day the change takes effect, "YYYY-MM-DD", sealed by
	// the consumer's browser on a scheduled move. The handler refuses a dispatch
	// whose body effective_date differs from this one, or where only one is
	// present.
	EffectiveDate string `json:"effective_date,omitempty"`
	// Product is the partner product line this account sits under, sealed
	// beside AccountNumber. Route on Product.Code. Nil for a plain account,
	// and nil (with a log line) when the sealed value is malformed: the update
	// is still handled.
	Product *Product `json:"product,omitempty"`
}

// Product is one of your product lines, as sealed in the session envelope.
// Code is your own routing key and survives a rename; ID is stable; Name is
// the display name at the time of sealing.
type Product struct {
	ID   string `json:"id"`
	Code string `json:"code"`
	Name string `json:"name"`
}

// ProductCodePattern is what a product code must look like for this SDK to
// expose it.
var ProductCodePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

// ReadProduct reads a sealed product tolerantly. Anything that is not a JSON
// object with a string id and a string code matching ProductCodePattern is
// nil, never an error: refusing a change of address over a routing hint would
// lose the change. A missing or empty name reads as the code.
func ReadProduct(raw json.RawMessage) *Product {
	var m map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil || m == nil {
		return nil
	}
	id, idOK := m["id"].(string)
	code, codeOK := m["code"].(string)
	if !idOK || !codeOK || !ProductCodePattern.MatchString(code) {
		return nil
	}
	name, _ := m["name"].(string)
	if name == "" {
		name = code
	}
	return &Product{ID: id, Code: code, Name: name}
}

// UnmarshalJSON reads every field as usual except product, which is read
// tolerantly so a malformed one cannot fail the decrypt.
func (d *SessionData) UnmarshalJSON(b []byte) error {
	type plain SessionData
	aux := struct {
		*plain
		Product json.RawMessage `json:"product"`
	}{plain: (*plain)(d)}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	d.Product = ReadProduct(aux.Product)
	if d.Product == nil && len(aux.Product) > 0 && string(aux.Product) != "null" {
		log.Printf("[OneAddress SDK] the session envelope carried a malformed product, so it is treated as absent and the update is handled as a plain account.")
	}
	return nil
}

// Types returns the kinds this update concerns, resolving the absent case to
// the address-only default so callers never have to.
func (d SessionData) Types() []string {
	if len(d.UpdateTypes) == 0 {
		return []string{"address"}
	}
	return d.UpdateTypes
}

// Concerns reports whether this update carries the given kind.
//
// Prefer this over checking a field for nil or "": it is correct for the
// absent-means-address case, and it keeps the question ("is my address record
// affected?") separate from the representation.
func (d SessionData) Concerns(kind string) bool {
	for _, t := range d.Types() {
		if t == kind {
			return true
		}
	}
	return false
}

// parsePKCS8PrivateKey parses a PKCS#8 private key (any algorithm) from PEM or
// bare base64 DER and returns the parsed key as an `any` for type-asserting.
func parsePKCS8PrivateKey(privateKeyPKCS8B64 string) (any, error) {
	keyB64 := privateKeyPKCS8B64
	keyB64 = strings.ReplaceAll(keyB64, "-----BEGIN PRIVATE KEY-----", "")
	keyB64 = strings.ReplaceAll(keyB64, "-----END PRIVATE KEY-----", "")
	keyB64 = strings.ReplaceAll(keyB64, "\r", "")
	keyB64 = strings.ReplaceAll(keyB64, "\n", "")
	keyB64 = strings.TrimSpace(keyB64)

	derBytes, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		derBytes, err = base64.RawStdEncoding.DecodeString(keyB64)
		if err != nil {
			return nil, fmt.Errorf("oneaddress: decode private key base64: %w", err)
		}
	}

	pkcsKey, err := x509.ParsePKCS8PrivateKey(derBytes)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: parse PKCS8 private key: %w", err)
	}
	return pkcsKey, nil
}

// loadECDHPrivateKey parses a PKCS#8 ECDH P-256 private key from PEM or bare
// base64 DER and converts it to an *ecdh.PrivateKey.
func loadECDHPrivateKey(privateKeyPKCS8B64 string) (*ecdh.PrivateKey, error) {
	pkcsKey, err := parsePKCS8PrivateKey(privateKeyPKCS8B64)
	if err != nil {
		return nil, err
	}
	ecdsaKey, ok := pkcsKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("oneaddress: private key is not an ECDSA/ECDH key")
	}
	ecdhPrivKey, err := ecdsaKey.ECDH()
	if err != nil {
		return nil, fmt.Errorf("oneaddress: convert to ECDH key: %w", err)
	}
	return ecdhPrivKey, nil
}

// unwrapSessionKeyRSA recovers SK_n via RSA-OAEP-256 key transport: the session
// key was encrypted directly to the partner's RSA public key (no epk, no HKDF).
func unwrapSessionKeyRSA(privateKeyPKCS8B64, wrappedKeyB64 string) ([]byte, error) {
	pkcsKey, err := parsePKCS8PrivateKey(privateKeyPKCS8B64)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := pkcsKey.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("oneaddress: private key is not an RSA key")
	}
	wrapped, err := decodeB64(wrappedKeyB64)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: decode wrapped_key: %w", err)
	}
	skN, err := rsa.DecryptOAEP(sha256.New(), nil, rsaKey, wrapped, nil)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: RSA-OAEP unwrap SK_n: %w", err)
	}
	return skN, nil
}

// unwrapSessionKeyHybrid recovers SK_n via the post-quantum hybrid X-Wing wrap.
// The KEM ciphertext (share.EPK) is X-Wing-decapsulated with the partner 32-byte
// secret to recover the shared secret; HKDF-SHA256 (pq1-scoped info) derives the
// AES key that unwraps SK_n. wrapped_key = salt[32] || iv[12] || ct+tag.
func unwrapSessionKeyHybrid(privateKeySeedB64, epkB64, wrappedKeyB64, partnerID string) ([]byte, error) {
	seed, err := decodeB64(privateKeySeedB64)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: decode X-Wing secret: %w", err)
	}
	if len(seed) != xwing.SeedSize {
		return nil, fmt.Errorf("oneaddress: X-Wing secret must be %d bytes, got %d", xwing.SeedSize, len(seed))
	}
	kemCt, err := decodeB64(epkB64)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: decode KEM ciphertext (epk): %w", err)
	}
	// circl panics on a ciphertext of the wrong length; refuse it by name.
	if len(kemCt) != xwing.CiphertextSize {
		return nil, fmt.Errorf("oneaddress: X-Wing KEM ciphertext must be %d bytes, got %d", xwing.CiphertextSize, len(kemCt))
	}
	sharedSecret := xwing.Decapsulate(kemCt, seed)
	return unwrapWithSharedSecret(sharedSecret, wrappedKeyB64, hybridWrapInfo(partnerID))
}

// sessionWrapInfo is the HKDF info for the ECDH-ES wrap, bound to partnerID.
func sessionWrapInfo(partnerID string) []byte {
	return []byte("oneaddress:session-key-wrap:" + partnerID)
}

// hybridWrapInfo is the HKDF info for the X-Wing wrap (pq1-scoped).
func hybridWrapInfo(partnerID string) []byte {
	return []byte("oneaddress:session-key-wrap:pq1:" + partnerID)
}

// unwrapWithSharedSecret is everything AFTER the private-key step for the ECDH
// and X-Wing wraps: HKDF-SHA256 over the raw shared secret derives the wrap key,
// which AES-256-GCM-unwraps SK_n. wrapped_key = salt[32] || iv[12] || ct+tag.
//
// It is shared by the key path and the PrivateKeyOperations path on purpose:
// the two differ only in who computes the shared secret, and the arithmetic
// after that must not be allowed to drift between them.
func unwrapWithSharedSecret(sharedSecret []byte, wrappedKeyB64 string, info []byte) ([]byte, error) {
	wrapped, err := decodeB64(wrappedKeyB64)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: decode wrapped_key: %w", err)
	}
	if len(wrapped) < wrapSaltLen+wrapIVLen+gcmTagLen {
		return nil, fmt.Errorf("oneaddress: wrapped_key too short")
	}
	wrapSalt := wrapped[:wrapSaltLen]
	wrapIV := wrapped[wrapSaltLen : wrapSaltLen+wrapIVLen]
	wrappedSK := wrapped[wrapSaltLen+wrapIVLen:]

	wrapKey := make([]byte, 32)
	if _, err := io.ReadFull(gohkdf.New(sha256.New, sharedSecret, wrapSalt, info), wrapKey); err != nil {
		return nil, fmt.Errorf("oneaddress: HKDF derive wrap key: %w", err)
	}
	skN, err := aesGCMOpen(wrapKey, wrapIV, wrappedSK)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: unwrap SK_n: %w", err)
	}
	return skN, nil
}

// ecdhSharedSecretFromKey performs the ECDH-ES private-key step with a local
// PKCS#8 P-256 key: the raw 32-byte X coordinate for the share's ephemeral key.
func ecdhSharedSecretFromKey(privateKeyPKCS8B64, epkB64 string) ([]byte, error) {
	priv, err := loadECDHPrivateKey(privateKeyPKCS8B64)
	if err != nil {
		return nil, err
	}
	epkBytes, err := decodeB64(epkB64)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: decode epk: %w", err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(epkBytes)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: parse epk SPKI: %w", err)
	}
	ecdsaPub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("oneaddress: epk is not an ECDSA/ECDH public key")
	}
	ephemeralPub, err := ecdsaPub.ECDH()
	if err != nil {
		return nil, fmt.Errorf("oneaddress: convert epk to ECDH: %w", err)
	}
	shared, err := priv.ECDH(ephemeralPub)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: ECDH derive: %w", err)
	}
	return shared, nil
}

// PrivateKeyOperations is a private key the SDK is never given: a delegate that
// performs ONLY the one private-key step of a session unwrap, so the key can
// stay inside a KMS or HSM that will not export it. Everything after that step
// (HKDF with the same salt and info, the AES-GCM unwrap of SK_n, the envelope
// decrypt) stays in this SDK, shared with the key path.
//
// Name identifies the backing source in error messages only. Never a credential.
//
// The operations are OPTIONAL, because a KMS offers only some of them. Implement
// whichever of ECDHDeriver, RSAOAEPDecrypter and XWingDecapsulator your source
// supports; the SDK detects them with a type assertion. A share whose alg needs
// an operation the delegate lacks is refused by name BEFORE anything is called,
// rather than falling back to something the operator did not ask for.
//
// They are not equally protective:
//   - RSAOAEPDecrypter is the strongest. SK_n is recovered inside the KMS and
//     only SK_n comes back.
//   - ECDHDeriver and XWingDecapsulator keep the private key inside the KMS,
//     but the per-dispatch shared secret comes back. It opens that one dispatch
//     and nothing else.
//
// Implementations MUST NOT log, cache or persist anything they return. A method
// that needs a context or deadline should apply its own; the SDK's entry points
// take none.
type PrivateKeyOperations interface {
	Name() string
}

// ECDHDeriver performs P-256 ECDH for the ECDH-ES+HKDF-SHA256+A256GCM wrap.
//
// DeriveSharedSecret returns the raw shared secret for epkSPKI (the share's
// ephemeral public key, DER SPKI): the X coordinate of the shared point, 32
// bytes, with NO KDF applied. AWS KMS DeriveSharedSecret returns exactly this.
// A source that applies its own KDF first is not usable here.
type ECDHDeriver interface {
	DeriveSharedSecret(epkSPKI []byte) ([]byte, error)
}

// RSAOAEPDecrypter performs the RSA-OAEP-256+A256GCM unwrap: RSA-OAEP with
// SHA-256 and MGF1-SHA-256 over the share's raw wrapped_key bytes, returning
// SK_n directly.
type RSAOAEPDecrypter interface {
	DecryptRSAOAEP(wrappedKey []byte) ([]byte, error)
}

// XWingDecapsulator performs X-Wing (ML-KEM-768 + X25519) decapsulation for the
// MLKEM768X25519+HKDF-SHA256+A256GCM wrap. kemCiphertext is the share's epk,
// decoded (1120 bytes); the return is the raw 32-byte shared secret with NO KDF
// applied. Google Cloud KMS Decapsulate on a KEM_XWING key returns exactly this.
type XWingDecapsulator interface {
	DecapsulateXWing(kemCiphertext []byte) ([]byte, error)
}

// DecryptSession decrypts a D5 session envelope.
//
// The two-step decrypt:
//  1. Unwrap share.WrappedKey via ECDH-ES + HKDF-SHA256 + AES-256-GCM (info =
//     "oneaddress:session-key-wrap:{partnerID}") using the private key matching
//     share.KeyID. Recovers SK_n.
//  2. AES-256-GCM-decrypt envelopeB64 using SK_n. Recovers SessionData.
//
// Look up the private key for share.KeyID from your key store BEFORE calling;
// this function does not pick a key for you. partnerID is bound into the HKDF
// info string, so the wrong partnerID (or wrong key) fails the GCM auth tag.
//
// For a key held in a KMS or HSM, use DecryptSessionWith.
func DecryptSession(share SessionKeyShare, envelopeB64, privateKeyPKCS8B64, partnerID string) (*SessionData, error) {
	return unmarshalSessionData(decryptSessionRaw(share, envelopeB64, privateKeyPKCS8B64, partnerID))
}

// DecryptSessionWith is DecryptSession for a private key the SDK never holds:
// ops performs the one private-key step (see PrivateKeyOperations) and the rest
// of the decrypt is identical. ops must be the source for share.KeyID.
func DecryptSessionWith(share SessionKeyShare, envelopeB64 string, ops PrivateKeyOperations, partnerID string) (*SessionData, error) {
	if ops == nil {
		return nil, fmt.Errorf("oneaddress: PrivateKeyOperations is nil")
	}
	return unmarshalSessionData(decryptSessionCore(share, envelopeB64, "", ops, partnerID))
}

func unmarshalSessionData(plaintext []byte, err error) (*SessionData, error) {
	if err != nil {
		return nil, err
	}
	var data SessionData
	if err = json.Unmarshal(plaintext, &data); err != nil {
		return nil, fmt.Errorf("oneaddress: unmarshal session data: %w", err)
	}
	return &data, nil
}

// decryptSessionRaw performs the two-step session-envelope decrypt and returns
// the recovered plaintext JSON WITHOUT unmarshalling it into a specific struct.
//
// Both DecryptSession (-> SessionData) and DecryptLoaEncrypted (-> OneAddressD5LOA)
// share this crypto core: a D5 loa_encrypted block is wrapped to the SAME key_id
// and uses the same session-key-wrap scheme as the address envelope, but its
// plaintext is a DIFFERENT document (LOA fields, not address fields). Keeping the
// crypto separate from the final Unmarshal lets each caller decode into the right
// target; decoding LOA JSON into SessionData would silently drop every field.
func decryptSessionRaw(share SessionKeyShare, envelopeB64, privateKeyPKCS8B64, partnerID string) ([]byte, error) {
	return decryptSessionCore(share, envelopeB64, privateKeyPKCS8B64, nil, partnerID)
}

// requiredOperation names the delegate method a wrap alg needs.
func requiredOperation(alg string) string {
	switch alg {
	case rsaSessionAlg:
		return "DecryptRSAOAEP"
	case hybridSessionAlg:
		return "DecapsulateXWing"
	case mlkem1024P384SessionAlg:
		return "DecapsulateMLKEM1024P384"
	default:
		return "DeriveSharedSecret"
	}
}

func cannotDo(ops PrivateKeyOperations, alg string) error {
	return fmt.Errorf("oneaddress: key source %q cannot do %s, which %s requires.", ops.Name(), requiredOperation(alg), alg)
}

// checkSharedSecretLen refuses a delegate's shared secret that is not 32 bytes.
// A KMS that applied its own KDF, or answered for the wrong curve, lands here
// rather than as an auth-tag failure that reads as a wrong key.
func checkSharedSecretLen(ops PrivateKeyOperations, secret []byte, what string) error {
	if len(secret) != 32 {
		return fmt.Errorf("oneaddress: key source %q returned a %d-byte shared secret; %s is 32 bytes with no KDF applied.", ops.Name(), len(secret), what)
	}
	return nil
}

// decryptSessionCore is the one implementation behind both entry points. When
// ops is nil the private-key step uses privateKeyPKCS8B64; otherwise ops
// performs it. Everything else is common.
func decryptSessionCore(share SessionKeyShare, envelopeB64, privateKeyPKCS8B64 string, ops PrivateKeyOperations, partnerID string) ([]byte, error) {
	if share.Alg != sessionAlg && share.Alg != rsaSessionAlg && share.Alg != hybridSessionAlg && share.Alg != mlkem1024P384SessionAlg {
		return nil, fmt.Errorf("oneaddress: unsupported session alg %q", share.Alg)
	}
	if share.V != 2 {
		return nil, fmt.Errorf("oneaddress: unsupported share version %d", share.V)
	}

	// A delegate cannot do every algorithm, and the refusal has to be explicit
	// and happen BEFORE anything is called. Failing later surfaces as a GCM
	// auth-tag error, which reads as "wrong key".
	var (
		ecdhOps  ECDHDeriver
		rsaOps   RSAOAEPDecrypter
		xwingOps XWingDecapsulator
		pq2Ops   MLKEM1024P384Decapsulator
	)
	if ops != nil {
		var ok bool
		switch share.Alg {
		case rsaSessionAlg:
			rsaOps, ok = ops.(RSAOAEPDecrypter)
		case hybridSessionAlg:
			xwingOps, ok = ops.(XWingDecapsulator)
		case mlkem1024P384SessionAlg:
			pq2Ops, ok = ops.(MLKEM1024P384Decapsulator)
		default:
			ecdhOps, ok = ops.(ECDHDeriver)
		}
		if !ok {
			return nil, cannotDo(ops, share.Alg)
		}
	}

	// ── Recover SK_n (the AES-256-GCM session key) per wrap scheme ───────────
	var skN []byte
	var err error
	switch share.Alg {
	case mlkem1024P384SessionAlg:
		// Post-quantum hybrid (ML-KEM-1024 + P-384). share.EPK is the 1665-byte
		// KEM ciphertext; the key path's private key is the 32-byte seed.
		kemCt, derr := decodeB64(share.EPK)
		if derr != nil {
			return nil, fmt.Errorf("oneaddress: decode KEM ciphertext (epk): %w", derr)
		}
		var shared []byte
		if ops == nil {
			seed, serr := decodeB64(privateKeyPKCS8B64)
			if serr != nil {
				return nil, fmt.Errorf("oneaddress: decode ML-KEM-1024 + P-384 secret: %w", serr)
			}
			shared, err = mlkem1024P384Decapsulate(kemCt, seed)
			if err != nil {
				return nil, err
			}
		} else {
			shared, err = pq2Ops.DecapsulateMLKEM1024P384(kemCt)
			if err != nil {
				return nil, fmt.Errorf("oneaddress: key source %q DecapsulateMLKEM1024P384: %w", ops.Name(), err)
			}
			if err = checkSharedSecretLen(ops, shared, "ML-KEM-1024 + P-384 decapsulation"); err != nil {
				return nil, err
			}
		}
		skN, err = unwrapWithSharedSecret(shared, share.WrappedKey, mlkem1024P384WrapInfo(partnerID))
	case hybridSessionAlg:
		// Post-quantum hybrid (X-Wing). share.EPK is the KEM ciphertext. For the
		// key path privateKeyPKCS8B64 carries the 32-byte X-Wing secret (base64).
		if ops == nil {
			skN, err = unwrapSessionKeyHybrid(privateKeyPKCS8B64, share.EPK, share.WrappedKey, partnerID)
			break
		}
		kemCt, derr := decodeB64(share.EPK)
		if derr != nil {
			return nil, fmt.Errorf("oneaddress: decode KEM ciphertext (epk): %w", derr)
		}
		shared, oerr := xwingOps.DecapsulateXWing(kemCt)
		if oerr != nil {
			return nil, fmt.Errorf("oneaddress: key source %q DecapsulateXWing: %w", ops.Name(), oerr)
		}
		if err = checkSharedSecretLen(ops, shared, "X-Wing decapsulation"); err != nil {
			return nil, err
		}
		skN, err = unwrapWithSharedSecret(shared, share.WrappedKey, hybridWrapInfo(partnerID))
	case rsaSessionAlg:
		// RSA-OAEP-256 key transport: no epk, no HKDF, partnerID not bound.
		if ops == nil {
			skN, err = unwrapSessionKeyRSA(privateKeyPKCS8B64, share.WrappedKey)
			break
		}
		wrapped, derr := decodeB64(share.WrappedKey)
		if derr != nil {
			return nil, fmt.Errorf("oneaddress: decode wrapped_key: %w", derr)
		}
		// The whole unwrap happens inside the holder; only SK_n comes back.
		skN, err = rsaOps.DecryptRSAOAEP(wrapped)
		if err != nil {
			return nil, fmt.Errorf("oneaddress: key source %q DecryptRSAOAEP: %w", ops.Name(), err)
		}
	default:
		// ECDH-ES. The shared secret is the ONLY step that needs the private
		// key, which is why it is the only step a delegate replaces.
		var shared []byte
		if ops == nil {
			shared, err = ecdhSharedSecretFromKey(privateKeyPKCS8B64, share.EPK)
			if err != nil {
				return nil, err
			}
		} else {
			epkBytes, derr := decodeB64(share.EPK)
			if derr != nil {
				return nil, fmt.Errorf("oneaddress: decode epk: %w", derr)
			}
			shared, err = ecdhOps.DeriveSharedSecret(epkBytes)
			if err != nil {
				return nil, fmt.Errorf("oneaddress: key source %q DeriveSharedSecret: %w", ops.Name(), err)
			}
			if err = checkSharedSecretLen(ops, shared, "P-256 ECDH"); err != nil {
				return nil, err
			}
		}
		skN, err = unwrapWithSharedSecret(shared, share.WrappedKey, sessionWrapInfo(partnerID))
	}
	if err != nil {
		return nil, err
	}

	// ── Decrypt envelope: iv[12] || ciphertext+tag ───────────────────────────
	env, err := decodeB64(envelopeB64)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: decode session_envelope: %w", err)
	}
	if len(env) < sessionIVLen+gcmTagLen {
		return nil, fmt.Errorf("oneaddress: session_envelope too short")
	}
	plaintext, err := aesGCMOpen(skN, env[:sessionIVLen], env[sessionIVLen:])
	if err != nil {
		return nil, fmt.Errorf("oneaddress: decrypt session_envelope: %w", err)
	}
	return plaintext, nil
}

// aesGCMOpen decrypts ciphertext||tag with a 256-bit key + 12-byte nonce.
func aesGCMOpen(key, iv, ciphertextWithTag []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, iv, ciphertextWithTag, nil)
}

// ── Address validation + comparison ──────────────────────────────────────────

var addressRequiredFields = []string{"street", "suburb", "state", "postcode", "country"}

// ValidateAddress returns an error if the decrypted payload is missing any of
// street/suburb/state/postcode/country (or any is not a non-empty string).
func ValidateAddress(raw map[string]any) error {
	if raw == nil {
		return fmt.Errorf("oneaddress: decrypted address payload is nil")
	}
	for _, f := range addressRequiredFields {
		s, ok := raw[f].(string)
		if !ok || s == "" {
			return fmt.Errorf("oneaddress: decrypted address is missing required field %q", f)
		}
	}
	return nil
}

var streetSuffixMap = map[string]string{
	"st": "street", "str": "street",
	"rd":  "road",
	"ave": "avenue", "av": "avenue",
	"blvd": "boulevard",
	"dr":   "drive",
	"ct":   "court",
	"cres": "crescent", "cr": "crescent",
	"pl":   "place",
	"ln":   "lane",
	"hwy":  "highway",
	"pde":  "parade",
	"pkwy": "parkway",
	"ter":  "terrace",
	"cl":   "close",
}

var wsRe = regexp.MustCompile(`\s+`)
var trailingPunct = regexp.MustCompile(`[.,]$`)
var postcodeRe = regexp.MustCompile(`^\d{1,4}$`)

func normaliseLine(value string) string {
	collapsed := wsRe.ReplaceAllString(strings.TrimSpace(strings.ToLower(value)), " ")
	if collapsed == "" {
		return ""
	}
	toks := strings.Split(collapsed, " ")
	for i, tok := range toks {
		tok = trailingPunct.ReplaceAllString(tok, "")
		if exp, ok := streetSuffixMap[tok]; ok {
			toks[i] = exp
		} else {
			toks[i] = tok
		}
	}
	return strings.Join(toks, " ")
}

func normaliseToken(value string) string {
	return wsRe.ReplaceAllString(strings.TrimSpace(strings.ToLower(value)), " ")
}

func normalisePostcode(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ""
	}
	if postcodeRe.MatchString(trimmed) {
		for len(trimmed) < 4 {
			trimmed = "0" + trimmed
		}
		return trimmed
	}
	return strings.ToLower(trimmed)
}

// ComparableAddress is the loose address shape accepted by CompareAddresses.
// AddressLine1 is supported as an alias for Street.
type ComparableAddress struct {
	Street       string
	Suburb       string
	State        string
	Postcode     string
	Country      string
	AddressLine1 string
}

// CompareAddresses reports whether two addresses are the same after
// normalisation: AU street-suffix abbreviations are expanded, suburb/state are
// case-folded, postcode is left-padded to 4 digits, and country is only
// enforced when both sides supply it. Conservative — returns false when in doubt.
func CompareAddresses(a, b ComparableAddress) bool {
	aStreet := a.Street
	if aStreet == "" {
		aStreet = a.AddressLine1
	}
	bStreet := b.Street
	if bStreet == "" {
		bStreet = b.AddressLine1
	}
	if s, t := normaliseLine(aStreet), normaliseLine(bStreet); s == "" || t == "" || s != t {
		return false
	}
	if s, t := normaliseToken(a.Suburb), normaliseToken(b.Suburb); s == "" || t == "" || s != t {
		return false
	}
	if s, t := normaliseToken(a.State), normaliseToken(b.State); s == "" || t == "" || s != t {
		return false
	}
	if s, t := normalisePostcode(a.Postcode), normalisePostcode(b.Postcode); s == "" || t == "" || s != t {
		return false
	}
	if s, t := normaliseToken(a.Country), normaliseToken(b.Country); s != "" && t != "" && s != t {
		return false
	}
	return true
}
