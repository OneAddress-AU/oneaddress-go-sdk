package oneaddress

// The connection-verification commitment (3 Nov 2026). A receiver that
// decrypts an indexed address.test answers {verification: true, index,
// commitment}, where
//
//	commitment = lowercase hex HMAC-SHA256(webhook secret, VerificationCommitmentString(...))
//
// and OneAddress builds the same string over the record it fabricated and
// compares. The name and address travel only inside the sealed envelope, so the
// commitment cannot be produced without decrypting; the secret means only your
// own receiver can answer; the verification id and index stop an earlier answer
// being replayed.
//
// The string is part of the wire contract and is reproduced byte for byte
// against the verification_commitment vectors in the shared
// test-vectors.json, beside the TypeScript, Python, Java and C# SDKs. Inputs
// are STRUCTURED fields from the decrypted envelope, never a formatted
// address, because a formatter is exactly where two sides drift.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// VerificationCommitmentVersion is the first line of the canonical string. It
// keeps the string disjoint from the webhook signing string
// "<timestamp>.<body>", whose first character is a digit, so the two HMACs
// under one secret can never stand in for each other.
const VerificationCommitmentVersion = "oa-verify.v1"

// VerificationCommitmentField is the reply field the commitment travels in.
const VerificationCommitmentField = "commitment"

// VerificationCommitmentRecord is the decrypted fields a commitment covers,
// read from the session envelope exactly as decrypted. The fields are any, not
// string, on purpose: a value that is not a JSON string (null, a number) is the
// empty string in the canonical form, and typing them as string would make a
// caller default or format them first.
type VerificationCommitmentRecord struct {
	Name     any // verified_name
	Street   any // new_address.street
	Suburb   any // new_address.suburb
	State    any // new_address.state
	Postcode any // new_address.postcode
	Country  any // new_address.country
}

// NormaliseCommitmentField is the per-field normalisation. A non-string is "";
// runs of ASCII whitespace (tab, LF, VT, FF, CR, space) become one space;
// leading and trailing spaces are removed. No case folding and no Unicode
// normalisation, and NBSP is not whitespace, which is why this does not use
// strings.Fields or strings.TrimSpace.
func NormaliseCommitmentField(value any) string {
	s, ok := value.(string)
	if !ok {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	inRun := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\t', '\n', '\v', '\f', '\r', ' ':
			if !inRun {
				b.WriteByte(' ')
				inRun = true
			}
		default:
			b.WriteByte(c)
			inRun = false
		}
	}
	return strings.Trim(b.String(), " ")
}

// VerificationCommitmentString is the exact string a commitment is the HMAC
// of: nine lines joined by "\n", namely the version, the verification id, the
// decimal index, then name, street, suburb, state, postcode and country. index
// must be a positive integer.
func VerificationCommitmentString(verificationID string, index int, record VerificationCommitmentRecord) (string, error) {
	if index <= 0 {
		return "", fmt.Errorf("oneaddress: verification commitment index must be a positive integer, got %d", index)
	}
	return strings.Join([]string{
		VerificationCommitmentVersion,
		NormaliseCommitmentField(verificationID),
		fmt.Sprintf("%d", index),
		NormaliseCommitmentField(record.Name),
		NormaliseCommitmentField(record.Street),
		NormaliseCommitmentField(record.Suburb),
		NormaliseCommitmentField(record.State),
		NormaliseCommitmentField(record.Postcode),
		NormaliseCommitmentField(record.Country),
	}, "\n"), nil
}

// ComputeVerificationCommitment returns the lowercase hex HMAC-SHA256, under
// secret, of VerificationCommitmentString. The Handler does this for you when
// WithTest is wired. Call it yourself only if you answer address.test without
// the Handler, passing the secret that VERIFIED the request's signature (see
// MatchingWebhookSecret: inside a rotation grace window that may be the
// previous one) and the fields exactly as decrypted.
func ComputeVerificationCommitment(secret, verificationID string, index int, record VerificationCommitmentRecord) (string, error) {
	if secret == "" {
		return "", errors.New("oneaddress: a verification commitment needs the webhook secret")
	}
	canonical, err := VerificationCommitmentString(verificationID, index, record)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// MatchingWebhookSecret returns the secret that verified this request, and
// false when neither did. Same rule as VerifyWithGrace, which is a wrapper over
// it, so the two cannot disagree about which requests are authentic.
//
// It exists for the verification commitment: the receiver keys its answer with
// the secret OneAddress signed with, and during a rotation grace window that
// may be the previous one.
func MatchingWebhookSecret(rawBody, timestamp, signature, current string, previous *string, graceUntil *time.Time) (string, bool) {
	if VerifySignature(rawBody, signature, timestamp, current) {
		return current, true
	}
	if previous != nil && graceUntil != nil && time.Now().Before(*graceUntil) &&
		VerifySignature(rawBody, signature, timestamp, *previous) {
		return *previous, true
	}
	return "", false
}

// commitmentRecordFromSession reads the commitment's fields from the RAW
// decrypted session JSON: verified_name and new_address's street, suburb,
// state, postcode and country as they were in the envelope, never from a
// formatted or defaulted Address.
func commitmentRecordFromSession(raw map[string]any) VerificationCommitmentRecord {
	addr, _ := raw["new_address"].(map[string]any)
	return VerificationCommitmentRecord{
		Name:     raw["verified_name"],
		Street:   addr["street"],
		Suburb:   addr["suburb"],
		State:    addr["state"],
		Postcode: addr["postcode"],
		Country:  addr["country"],
	}
}
