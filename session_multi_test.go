package oneaddress

import (
	"encoding/json"
	"os"
	"testing"
)

// Multi-kind envelopes, against the canonical `session_multi` vectors.
//
// The unwrap is byte-identical to session-d5-1 — anything failing here is about
// the SHAPE of the plaintext, which is exactly the thing five independent SDK
// implementations can quietly disagree about. That is the whole reason these
// are known-answer vectors produced by the OneAddress encryptor rather than
// fixtures written by hand alongside each decoder.

type multiVectorFile struct {
	SessionMulti []struct {
		ID                  string          `json:"id"`
		PartnerID           string          `json:"partner_id"`
		PartnerPrivKeyPKCS8 string          `json:"partner_private_key_pkcs8_b64"`
		SessionKeyShare     SessionKeyShare `json:"session_key_share"`
		SessionEnvelope     string          `json:"session_envelope"`
	} `json:"session_multi"`
	SessionD5 []struct {
		PartnerID           string          `json:"partner_id"`
		PartnerPrivKeyPKCS8 string          `json:"partner_private_key_pkcs8_b64"`
		SessionKeyShare     SessionKeyShare `json:"session_key_share"`
		SessionEnvelope     string          `json:"session_envelope"`
	} `json:"session_d5"`
}

func loadMultiVectors(t *testing.T) multiVectorFile {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v multiVectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	return v
}

func findMulti(t *testing.T, v multiVectorFile, id string) (SessionKeyShare, string, string, string) {
	t.Helper()
	for _, m := range v.SessionMulti {
		if m.ID == id {
			return m.SessionKeyShare, m.SessionEnvelope, m.PartnerPrivKeyPKCS8, m.PartnerID
		}
	}
	t.Fatalf("vector %s not found", id)
	return SessionKeyShare{}, "", "", ""
}

func TestSessionMultiCarriesAllThreeKinds(t *testing.T) {
	v := loadMultiVectors(t)
	share, env, key, pid := findMulti(t, v, "session-multi-1")

	data, err := DecryptSession(share, env, key, pid)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if got := data.Types(); len(got) != 3 {
		t.Fatalf("update_types = %v, want 3 kinds", got)
	}
	for _, kind := range []string{"address", "phone", "email"} {
		if !data.Concerns(kind) {
			t.Errorf("Concerns(%q) = false, want true", kind)
		}
	}

	// Canonical form IS the contract for the scalar kinds: a recipient that
	// stores "0412 345 678" cannot find "+61412345678", and they are the same
	// number. Pinning the exact strings is the point of a known-answer vector.
	if data.NewPhone != "+61412345678" {
		t.Errorf("NewPhone = %q, want canonical E.164", data.NewPhone)
	}
	if data.NewEmail != "timothy.hooper@example.com" {
		t.Errorf("NewEmail = %q, want lowercased", data.NewEmail)
	}
	if data.NewAddress == nil {
		t.Fatal("NewAddress = nil, want an address on the maximal vector")
	}
	if data.NewAddress.Street != "42 Wallaby Way" {
		t.Errorf("Street = %q", data.NewAddress.Street)
	}
}

func TestSessionMultiContactOnlyHasNoAddress(t *testing.T) {
	// The case that breaks a decoder assuming an address is always present. A
	// receiver only ever sees this if it declared it accepts phone updates —
	// but if it did, it must handle the absence, and this is where it finds out.
	v := loadMultiVectors(t)
	share, env, key, pid := findMulti(t, v, "session-multi-2")

	data, err := DecryptSession(share, env, key, pid)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if data.NewAddress != nil {
		t.Errorf("NewAddress = %+v, want nil on a phone-only update", data.NewAddress)
	}
	if data.Concerns("address") {
		t.Error("Concerns(\"address\") = true on a phone-only update")
	}
	if !data.Concerns("phone") {
		t.Error("Concerns(\"phone\") = false on a phone-only update")
	}
	if data.NewPhone != "+61412345678" {
		t.Errorf("NewPhone = %q", data.NewPhone)
	}
}

func TestAddressOnlyBaselineIsUnchanged(t *testing.T) {
	// The compatibility guarantee, asserted rather than assumed. Every
	// integration written before 11 Aug 2026 decrypts this exact blob and it
	// must keep meaning precisely what it meant — including carrying NO
	// update_types, since absence is defined to mean address-only and
	// back-stamping it would change a shipped contract for no gain.
	v := loadMultiVectors(t)
	if len(v.SessionD5) == 0 {
		t.Fatal("session_d5 vector missing")
	}
	d5 := v.SessionD5[0]

	data, err := DecryptSession(d5.SessionKeyShare, d5.SessionEnvelope, d5.PartnerPrivKeyPKCS8, d5.PartnerID)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if len(data.UpdateTypes) != 0 {
		t.Errorf("UpdateTypes = %v, want absent on the pre-existing vector", data.UpdateTypes)
	}
	// …and the absent case still resolves to address-only for the caller.
	if got := data.Types(); len(got) != 1 || got[0] != "address" {
		t.Errorf("Types() = %v, want [address]", got)
	}
	if data.NewPhone != "" || data.NewEmail != "" {
		t.Error("contact fields populated on an address-only vector")
	}
	if data.NewAddress == nil {
		t.Fatal("NewAddress = nil on the address-only vector")
	}
}
