package oneaddress

// D5 Letter of Authority (structured, encrypted per-partner).
//
// PR #574 removed the cleartext `letter_of_authority` block from
// `address.updated` dispatches. Consent now travels as `loa_encrypted` — a
// `{ session_envelope, session_key_share }` object wrapped to the SAME key_id as
// the address envelope. Decrypting it recovers a structured, signed D5 LOA whose
// signature covers a canonical pipe-joined form.
//
// The partner echoes a non-PII `loa_ref` (a hash of the canonical form) back in
// its `/api/confirm` callback so OneAddress can verify proof-of-receipt.
//
// Mirrors:
//   - packages/partner-sdk/src/index.ts (OneAddressD5LOA, canonicalD5LoaForm,
//     d5LoaRef, verifyD5LOA, decryptLoaEncrypted)
//   - apps/customer/src/lib/loa-d5.ts (canonicalLoaForm, d5LoaRef)

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
)

// LoaEncrypted is the per-partner `loa_encrypted` block: the D5 LOA sealed in a
// session envelope wrapped to the same key_id as the address envelope.
type LoaEncrypted struct {
	SessionEnvelope string          `json:"session_envelope"`
	SessionKeyShare SessionKeyShare `json:"session_key_share"`
}

// OneAddressD5LOA is the signed consent attestation recovered by decrypting a
// `loa_encrypted` block. Unlike the legacy freeform-text LOA, the D5 LOA is
// structured and its signature covers the canonical pipe-joined form (see
// CanonicalD5LoaForm).
//
// consumer_name is present here because this object only ever exists AFTER the
// partner decrypts loa_encrypted with its private key — it never travels in
// cleartext.
//
// The json tags are REQUIRED: Go's json unmarshal is case-insensitive but does
// not bridge the underscore, so `consumer_name` would not bind to ConsumerName
// without them.
type OneAddressD5LOA struct {
	ConsumerName        string `json:"consumer_name"`
	AuthorisationDate   string `json:"authorisation_date"`
	Scope               string `json:"scope"`
	UpdateUID           string `json:"update_uid"`
	OneAddressACN       string `json:"oneaddress_acn"`
	OneAddressSignature string `json:"oneaddress_signature"`
	// SignatureAlgorithm is "ECDSA-P256" (verifiable) or "HMAC-SHA256"
	// (deprecated: partners cannot verify). It covers both versions.
	SignatureAlgorithm string `json:"signature_algorithm"`

	// Version 2 (24 Oct 2026), nil on an LOA signed before it. Pointers so that
	// absent and empty can be told apart: a v2 signature beside a missing
	// partner_id is malformed, not v1. See CheckLoaV2.
	PartnerID             *string `json:"partner_id,omitempty"`
	EnvelopeSHA256        *string `json:"envelope_sha256,omitempty"`
	OneAddressSignatureV2 *string `json:"oneaddress_signature_v2,omitempty"`
	// ConsumerTypedAliases are names the consumer TYPED, signed apart from the
	// verified ConsumerName so the two cannot be mistaken for each other. At
	// most LoaMaxTypedAliases; nil on a v2 LOA is malformed. Read them through
	// TypedAliasesOf, which re-applies the shared alias rule.
	ConsumerTypedAliases *[]string `json:"consumer_typed_aliases,omitempty"`
}

// CanonicalD5LoaForm is the exact string OneAddress signs for a D5 LOA — it must
// be reproduced byte-for-byte before verifying the signature or computing the
// ref. Pipe-delimited in this order:
//
//	consumer_name|authorisation_date|scope|update_uid|oneaddress_acn
//
// Mirrors apps/customer/src/lib/loa-d5.ts → canonicalLoaForm.
func CanonicalD5LoaForm(loa OneAddressD5LOA) string {
	return loa.ConsumerName + "|" +
		loa.AuthorisationDate + "|" +
		loa.Scope + "|" +
		loa.UpdateUID + "|" +
		loa.OneAddressACN
}

// D5LoaRef recomputes the OneAddress LOA reference —
// base64url(SHA-256(canonical form)) with NO padding — from a decrypted D5 LOA.
//
// Echo the returned value in your /api/confirm callback's `loa_ref` field so
// OneAddress can verify, against the value it stored at dispatch time, that you
// decrypted a valid signed consent. The ref carries no name in the clear and is
// only computable after you decrypt the LOA.
//
// Mirrors packages/partner-sdk/src/index.ts → d5LoaRef and
// apps/customer/src/lib/loa-d5.ts → d5LoaRef.
func D5LoaRef(loa OneAddressD5LOA) string {
	sum := sha256.Sum256([]byte(CanonicalD5LoaForm(loa)))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// VerifyD5LOA verifies the ECDSA P-256 signature on a decrypted D5 LOA against
// OneAddress's SPKI public key (served at /.well-known/oneaddress-loa-key.pem).
//
// It reconstructs CanonicalD5LoaForm and verifies OneAddressSignature over its
// SHA-256 digest. The signature is IEEE P1363 (raw r||s, 64 bytes for P-256) —
// the same encoding the TS SDK's Web Crypto verify expects — NOT ASN.1 DER, so
// the 64-byte blob is split manually into (r, s).
//
// Returns false for an invalid signature, a malformed public key, a signature
// that is not exactly 64 bytes, or the deprecated HMAC-SHA256 algorithm (which
// partners cannot verify).
func VerifyD5LOA(loa OneAddressD5LOA, publicKeyPem string) bool {
	if loa.SignatureAlgorithm != "ECDSA-P256" {
		// HMAC-SHA256 LOAs (deprecated) can't be verified by partners — they
		// don't hold the HMAC key. Return false so callers know verification
		// wasn't possible.
		return false
	}

	pub, err := loadECDSAPublicKey(publicKeyPem)
	if err != nil {
		return false
	}

	// IEEE P1363: r || s, each 32 bytes for P-256.
	sig, err := hex.DecodeString(loa.OneAddressSignature)
	if err != nil || len(sig) != 64 {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])

	digest := sha256.Sum256([]byte(CanonicalD5LoaForm(loa)))
	return ecdsa.Verify(pub, digest[:], r, s)
}

// DecryptLoaEncrypted decrypts a per-partner loa_encrypted block to recover the
// signed OneAddressD5LOA. It uses the same session-key-wrap machinery as the
// address envelope (DecryptSession) — the LOA is wrapped to the SAME key_id, so
// the private key matching share.KeyID decrypts both.
//
// Look up the private key for loaEncrypted.SessionKeyShare.KeyID from your key
// store BEFORE calling. partnerID is bound into the HKDF info string (ECDH/hybrid
// wraps), so the wrong partnerID or wrong key fails the GCM auth tag.
func DecryptLoaEncrypted(loaEncrypted LoaEncrypted, privateKeyPKCS8B64, partnerID string) (*OneAddressD5LOA, error) {
	return unmarshalD5LOA(decryptSessionRaw(loaEncrypted.SessionKeyShare, loaEncrypted.SessionEnvelope, privateKeyPKCS8B64, partnerID))
}

// DecryptLoaEncryptedWith is DecryptLoaEncrypted for a private key held in a
// KMS or HSM (see PrivateKeyOperations). The LOA is wrapped to the same key_id
// as the address envelope, so a recipient who moves that key into a KMS must be
// able to open the consent evidence through the same delegate; otherwise the
// better-protected key would silently stop yielding the LOA.
func DecryptLoaEncryptedWith(loaEncrypted LoaEncrypted, ops PrivateKeyOperations, partnerID string) (*OneAddressD5LOA, error) {
	if ops == nil {
		return nil, fmt.Errorf("oneaddress: PrivateKeyOperations is nil")
	}
	return unmarshalD5LOA(decryptSessionCore(loaEncrypted.SessionKeyShare, loaEncrypted.SessionEnvelope, "", ops, partnerID))
}

func unmarshalD5LOA(plaintext []byte, err error) (*OneAddressD5LOA, error) {
	if err != nil {
		return nil, err
	}
	var loa OneAddressD5LOA
	if err = json.Unmarshal(plaintext, &loa); err != nil {
		return nil, fmt.Errorf("oneaddress: unmarshal D5 LOA: %w", err)
	}
	return &loa, nil
}

// loadECDSAPublicKey parses an EC P-256 public key from SPKI PEM or bare base64
// DER and returns it as an *ecdsa.PublicKey (for signature verification —
// distinct from loadECDHPublicKey, which converts to an ECDH key).
func loadECDSAPublicKey(spki string) (*ecdsa.PublicKey, error) {
	s := spki
	s = strings.ReplaceAll(s, "-----BEGIN PUBLIC KEY-----", "")
	s = strings.ReplaceAll(s, "-----END PUBLIC KEY-----", "")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.TrimSpace(s)

	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		if der, err = base64.RawStdEncoding.DecodeString(s); err != nil {
			return nil, fmt.Errorf("oneaddress: decode public key base64: %w", err)
		}
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: parse public key SPKI: %w", err)
	}
	ecdsaPub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("oneaddress: public key is not an ECDSA public key")
	}
	return ecdsaPub, nil
}
