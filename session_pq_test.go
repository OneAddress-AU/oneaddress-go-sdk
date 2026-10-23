package oneaddress

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// Verified against the canonical session-pq-1 vector — a real OneAddress-side
// blob wrapped with the post-quantum hybrid X-Wing KEM (ML-KEM-768 + X25519).
// circl's X-Wing (draft -05) interoperates with the noble-generated vector.

func TestDecryptSessionPQ(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var doc struct {
		SessionPQ []struct {
			PartnerID string          `json:"partner_id"`
			SeedB64   string          `json:"partner_private_key_xwing_seed_b64"`
			Share     SessionKeyShare `json:"session_key_share"`
			Envelope  string          `json:"session_envelope"`
			Expected  SessionData     `json:"expected_session_data"`
		} `json:"session_pq"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(doc.SessionPQ) == 0 {
		t.Fatal("no session_pq vectors")
	}
	v := doc.SessionPQ[0]

	got, err := DecryptSession(v.Share, v.Envelope, v.SeedB64, v.PartnerID)
	if err != nil {
		t.Fatalf("DecryptSession (X-Wing): %v", err)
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

	// Wrong X-Wing secret must fail the AEAD unwrap.
	wrongSeed := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := DecryptSession(v.Share, v.Envelope, wrongSeed, v.PartnerID); err == nil {
		t.Error("expected error with wrong X-Wing secret, got nil")
	}
}
