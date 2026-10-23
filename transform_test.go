package oneaddress

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// Round-trip verification: TransformAddress/TransformSession re-encrypt to a
// recipient key under a distinct HKDF info string. Because the output is the
// same wire shape as address_encrypted, we decrypt it back with DecryptAddress
// passing "transform:{id}" / "transform-session:{id}" as partnerID so the info
// matches. DecryptAddress is vector-locked to the TS reference, so a passing
// round-trip proves the re-encrypt side is wire-compatible. The vector's partner
// keypair doubles as the recipient key.

type transformVectors struct {
	Ecdh []struct {
		ID                  string `json:"id"`
		PartnerID           string `json:"partner_id"`
		PartnerPrivKeyPKCS8 string `json:"partner_private_key_pkcs8_b64"`
		PartnerPubKeySPKI   string `json:"partner_public_key_spki_b64"`
		EphemeralPubKeyRaw  string `json:"ephemeral_public_key_raw_b64"`
		HkdfSalt            string `json:"hkdf_salt_b64"`
		IV                  string `json:"iv_b64"`
		Ciphertext          string `json:"ciphertext_b64"`
		ExpectedPlaintext   string `json:"expected_plaintext"`
	} `json:"ecdh_aes_gcm"`
	SessionD5 []struct {
		PartnerID           string          `json:"partner_id"`
		PartnerPrivKeyPKCS8 string          `json:"partner_private_key_pkcs8_b64"`
		SessionKeyShare     SessionKeyShare `json:"session_key_share"`
		SessionEnvelope     string          `json:"session_envelope"`
		Expected            SessionData     `json:"expected_session_data"`
	} `json:"session_d5"`
}

func loadTransformVectors(t *testing.T) transformVectors {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v transformVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	return v
}

func TestTransformAddressRoundTrip(t *testing.T) {
	v := loadTransformVectors(t)
	e := v.Ecdh[0] // ecdh-1
	payload := EncryptedPayload{
		EphemeralPublicKey: e.EphemeralPubKeyRaw,
		IV:                 e.IV,
		Ciphertext:         e.Ciphertext,
		HKDFSalt:           e.HkdfSalt,
	}

	transformed, err := TransformAddress(payload, e.PartnerPrivKeyPKCS8, e.PartnerID, e.PartnerPubKeySPKI)
	if err != nil {
		t.Fatalf("TransformAddress: %v", err)
	}
	// No plaintext leaked; 65-byte uncompressed ephemeral point.
	eph, _ := base64.StdEncoding.DecodeString(transformed.EphemeralPublicKey)
	if len(eph) != 65 {
		t.Fatalf("ephemeral point = %d bytes, want 65", len(eph))
	}

	recovered, err := DecryptAddress(transformed, e.PartnerPrivKeyPKCS8, "transform:"+e.PartnerID)
	if err != nil {
		t.Fatalf("DecryptAddress(transformed): %v", err)
	}
	var want map[string]any
	_ = json.Unmarshal([]byte(e.ExpectedPlaintext), &want)
	got, _ := json.Marshal(recovered)
	wantJSON, _ := json.Marshal(want)
	if string(got) != string(wantJSON) {
		t.Errorf("round-trip plaintext = %s, want %s", got, wantJSON)
	}
}

func TestTransformAddressNonDeterministic(t *testing.T) {
	v := loadTransformVectors(t)
	e := v.Ecdh[0]
	payload := EncryptedPayload{EphemeralPublicKey: e.EphemeralPubKeyRaw, IV: e.IV, Ciphertext: e.Ciphertext, HKDFSalt: e.HkdfSalt}
	a, err := TransformAddress(payload, e.PartnerPrivKeyPKCS8, e.PartnerID, e.PartnerPubKeySPKI)
	if err != nil {
		t.Fatal(err)
	}
	b, err := TransformAddress(payload, e.PartnerPrivKeyPKCS8, e.PartnerID, e.PartnerPubKeySPKI)
	if err != nil {
		t.Fatal(err)
	}
	if a.Ciphertext == b.Ciphertext || a.EphemeralPublicKey == b.EphemeralPublicKey {
		t.Error("expected non-deterministic output (fresh ephemeral key + salt + iv)")
	}
}

func TestTransformSessionRoundTrip(t *testing.T) {
	v := loadTransformVectors(t)
	s := v.SessionD5[0]
	recipientSPKI := v.Ecdh[0].PartnerPubKeySPKI // same fixed keypair as the ecdh vectors

	transformed, err := TransformSession(s.SessionKeyShare, s.SessionEnvelope, s.PartnerPrivKeyPKCS8, s.PartnerID, recipientSPKI)
	if err != nil {
		t.Fatalf("TransformSession: %v", err)
	}
	recovered, err := DecryptAddress(transformed, s.PartnerPrivKeyPKCS8, "transform-session:"+s.PartnerID)
	if err != nil {
		t.Fatalf("DecryptAddress(transformed session): %v", err)
	}
	if recovered["verified_name"] != s.Expected.VerifiedName {
		t.Errorf("verified_name = %v, want %q", recovered["verified_name"], s.Expected.VerifiedName)
	}
	if recovered["account_number"] != s.Expected.AccountNumber {
		t.Errorf("account_number = %v, want %q", recovered["account_number"], s.Expected.AccountNumber)
	}
}
