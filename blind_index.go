package oneaddress

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// Blind-index matching (Phase 3).
//
// When a partner enables blind-index matching, OneAddress sends a
// `customer_match` block of HMAC blind indexes instead of the cleartext
// `customer` block, so the partner can locate a record without receiving
// plaintext email/name/account.
//
// The normalisation rules are part of the wire contract — both sides MUST
// normalise identically or the indexes won't match. Mirrors
// packages/crypto/src/index.ts and is verified against the canonical vectors
// in packages/protocol/src/test-vectors.json.

// BlindIndexField is one of "email", "name", or "account_number".
type BlindIndexField string

const (
	BlindIndexEmail         BlindIndexField = "email"
	BlindIndexName          BlindIndexField = "name"
	BlindIndexAccountNumber BlindIndexField = "account_number"
)

var blindIndexWhitespace = regexp.MustCompile(`\s+`)

// NormalizeForBlindIndex canonicalises a value before hashing. All fields
// NFKC-normalise then trim, then:
//   - email          -> lowercase
//   - name           -> lowercase, internal whitespace runs collapsed to one space
//   - account_number -> ALL whitespace removed, case PRESERVED
func NormalizeForBlindIndex(field BlindIndexField, value string) string {
	base := strings.TrimSpace(norm.NFKC.String(value))
	switch field {
	case BlindIndexEmail:
		return strings.ToLower(base)
	case BlindIndexName:
		return blindIndexWhitespace.ReplaceAllString(strings.ToLower(base), " ")
	case BlindIndexAccountNumber:
		return blindIndexWhitespace.ReplaceAllString(base, "")
	default:
		return base
	}
}

// ComputeBlindIndex computes the blind index for a single field:
//
//	base64url_nopad( HMAC-SHA256(secret, "oneaddress:bidx:<field>:<normalized>") )
//
// It returns the full 32-byte digest (43 base64url chars), untruncated.
func ComputeBlindIndex(secret string, field BlindIndexField, value string) string {
	normalized := NormalizeForBlindIndex(field, value)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("oneaddress:bidx:" + string(field) + ":" + normalized))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// CustomerBlindIndex is the blind-index match block that replaces the cleartext
// customer block. Email and AccountNumber are empty strings when not present.
type CustomerBlindIndex struct {
	Email         string   `json:"email,omitempty"`
	AccountNumber string   `json:"account_number,omitempty"`
	Names         []string `json:"names"`
}

// CustomerMatchFields are the raw matchable inputs for ComputeCustomerBlindIndex.
type CustomerMatchFields struct {
	Email         string
	AccountNumber string
	Name          string
	KnownNames    []string
}

// ComputeCustomerBlindIndex builds the full customer match block from the raw
// matchable fields. Empty/whitespace-only inputs are skipped; Names unions the
// legal name with KnownNames (in order), deduped by normalised form.
func ComputeCustomerBlindIndex(secret string, fields CustomerMatchFields) CustomerBlindIndex {
	out := CustomerBlindIndex{Names: []string{}}

	if strings.TrimSpace(fields.Email) != "" {
		out.Email = ComputeBlindIndex(secret, BlindIndexEmail, fields.Email)
	}
	if strings.TrimSpace(fields.AccountNumber) != "" {
		out.AccountNumber = ComputeBlindIndex(secret, BlindIndexAccountNumber, fields.AccountNumber)
	}

	nameValues := make([]string, 0, 1+len(fields.KnownNames))
	if strings.TrimSpace(fields.Name) != "" {
		nameValues = append(nameValues, fields.Name)
	}
	for _, n := range fields.KnownNames {
		if strings.TrimSpace(n) != "" {
			nameValues = append(nameValues, n)
		}
	}

	seen := make(map[string]struct{}, len(nameValues))
	for _, v := range nameValues {
		n := NormalizeForBlindIndex(BlindIndexName, v)
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out.Names = append(out.Names, ComputeBlindIndex(secret, BlindIndexName, v))
	}

	return out
}
