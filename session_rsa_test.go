package oneaddress

import (
	"encoding/json"
	"os"
	"testing"
)

// Verified against the canonical session-rsa-1 vector in
// packages/protocol/src/test-vectors.json — a real OneAddress-side blob wrapped
// with RSA-OAEP-256 (no epk, no HKDF).

func TestDecryptSessionRSA(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatalf("read test vectors: %v", err)
	}
	var doc struct {
		SessionRSA []struct {
			PartnerID                 string          `json:"partner_id"`
			PartnerPrivateKeyPKCS8B64 string          `json:"partner_private_key_pkcs8_b64"`
			SessionKeyShare           SessionKeyShare `json:"session_key_share"`
			SessionEnvelope           string          `json:"session_envelope"`
			Expected                  SessionData     `json:"expected_session_data"`
		} `json:"session_rsa"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse test vectors: %v", err)
	}
	if len(doc.SessionRSA) == 0 {
		t.Fatal("no session_rsa vectors")
	}

	v := doc.SessionRSA[0]
	got, err := DecryptSession(v.SessionKeyShare, v.SessionEnvelope, v.PartnerPrivateKeyPKCS8B64, v.PartnerID)
	if err != nil {
		t.Fatalf("DecryptSession (RSA): %v", err)
	}
	if got.VerifiedName != v.Expected.VerifiedName {
		t.Errorf("verified_name = %q, want %q", got.VerifiedName, v.Expected.VerifiedName)
	}
	if got.AccountNumber != v.Expected.AccountNumber {
		t.Errorf("account_number = %q, want %q", got.AccountNumber, v.Expected.AccountNumber)
	}
	if got.NewAddress.Street != v.Expected.NewAddress.Street {
		t.Errorf("street = %q, want %q", got.NewAddress.Street, v.Expected.NewAddress.Street)
	}
	if len(got.KnownNames) != len(v.Expected.KnownNames) {
		t.Fatalf("known_names len = %d, want %d", len(got.KnownNames), len(v.Expected.KnownNames))
	}
	for i := range got.KnownNames {
		if got.KnownNames[i] != v.Expected.KnownNames[i] {
			t.Errorf("known_names[%d] = %q, want %q", i, got.KnownNames[i], v.Expected.KnownNames[i])
		}
	}
}
