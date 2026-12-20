package oneaddress

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The session-pq2-1 vector was sealed by the relay's noble ml_kem1024_p384.
// Opening it with the stdlib (crypto/mlkem, crypto/ecdh, crypto/sha3) shows
// this SDK agrees with the other four on the same bytes. The KEM layer is
// checked on its own first, so a mismatch names the layer.

type pq2Vector struct {
	PartnerID string          `json:"partner_id"`
	SeedB64   string          `json:"partner_private_key_mlkem1024p384_seed_b64"`
	SSB64     string          `json:"kem_shared_secret_b64"`
	Share     SessionKeyShare `json:"session_key_share"`
	Envelope  string          `json:"session_envelope"`
	Expected  SessionData     `json:"expected_session_data"`
}

func loadPQ2(t *testing.T) pq2Vector {
	t.Helper()
	raw, err := os.ReadFile(pq2VectorsPath())
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var doc struct {
		V []pq2Vector `json:"session_pq2"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(doc.V) == 0 {
		t.Fatal("no session_pq2 vectors")
	}
	return doc.V[0]
}

func TestMLKEM1024P384KEMLayer(t *testing.T) {
	v := loadPQ2(t)
	seed, _ := base64.StdEncoding.DecodeString(v.SeedB64)
	ct, err := decodeB64(v.Share.EPK)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := mlkem1024P384Decapsulate(ct, seed)
	if err != nil {
		t.Fatalf("decapsulate: %v", err)
	}
	if got := base64.StdEncoding.EncodeToString(ss); got != v.SSB64 {
		t.Fatalf("shared secret = %s, want %s", got, v.SSB64)
	}
}

func TestDecryptSessionPQ2(t *testing.T) {
	v := loadPQ2(t)
	got, err := DecryptSession(v.Share, v.Envelope, v.SeedB64, v.PartnerID)
	if err != nil {
		t.Fatalf("DecryptSession (ML-KEM-1024 + P-384): %v", err)
	}
	if got.VerifiedName != v.Expected.VerifiedName || got.AccountNumber != v.Expected.AccountNumber ||
		got.NewAddress.Street != v.Expected.NewAddress.Street {
		t.Fatalf("session data mismatch: %+v", got)
	}

	wrong := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x01", 32)))
	if _, err := DecryptSession(v.Share, v.Envelope, wrong, v.PartnerID); err == nil {
		t.Error("expected error with a wrong seed")
	}
	if _, err := DecryptSession(v.Share, v.Envelope, v.SeedB64, "someone-else"); err == nil {
		t.Error("expected error with a wrong partner id")
	}
	relabelled := v.Share
	relabelled.Alg = hybridSessionAlg
	if _, err := DecryptSession(relabelled, v.Envelope, v.SeedB64, v.PartnerID); err == nil {
		t.Error("expected the share relabelled as X-Wing not to open")
	}
}

type pq2Delegate struct{ seed []byte }

func (d pq2Delegate) Name() string { return "test-kms" }
func (d pq2Delegate) DecapsulateMLKEM1024P384(ct []byte) ([]byte, error) {
	return mlkem1024P384Decapsulate(ct, d.seed)
}

type xwingOnlyDelegate struct{}

func (xwingOnlyDelegate) Name() string { return "xwing-only" }
func (xwingOnlyDelegate) DecapsulateXWing([]byte) ([]byte, error) {
	panic("wrong operation")
}

func TestDecryptSessionPQ2Delegate(t *testing.T) {
	v := loadPQ2(t)
	seed, _ := base64.StdEncoding.DecodeString(v.SeedB64)
	got, err := DecryptSessionWith(v.Share, v.Envelope, pq2Delegate{seed}, v.PartnerID)
	if err != nil {
		t.Fatalf("delegate: %v", err)
	}
	if got.VerifiedName != v.Expected.VerifiedName {
		t.Fatalf("verified_name = %q", got.VerifiedName)
	}
	_, err = DecryptSessionWith(v.Share, v.Envelope, xwingOnlyDelegate{}, v.PartnerID)
	if err == nil || !strings.Contains(err.Error(), "cannot do DecapsulateMLKEM1024P384") {
		t.Fatalf("want a refusal naming DecapsulateMLKEM1024P384, got %v", err)
	}
}
