package oneaddress

// D5 session-envelope + account.verify + address-helper conformance tests.
//
// The session vector is the `session-d5-1` entry from the canonical
// packages/protocol/src/test-vectors.json — a real OneAddress-side blob
// produced by @oneaddress/crypto.encryptSessionForPartner against the same
// fixed partner keypair as the ecdh-* vectors. Decrypting it here proves
// wire compatibility of the session-key-wrap format, base64url, the SPKI epk,
// and the `oneaddress:session-key-wrap:{partner_id}` HKDF info string.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	sdShareKeyID  = "11111111-2222-3333-4444-555555555555"
	sdWrappedKey  = "jd9eoxj26qPtw2b4pgEUFRStMJsvVyXBe-C0nd3ZoWQB1P2nqRYN32eQJx9PnbaR2GRrkHWbaLJu9hNLKi0gIR_Xt3GaJKMfmhx_3ZCWbZCMVak0ZahGAJ8hvmo"
	sdEPK         = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEN05BqD1PYe5TmtpC9ZK92PzgfL33y3ANmZI_9vlyIDTnwDeLOxNoODa29ACefZwz2Bzeu-6i_HGgAn3ga7-e_w"
	sdEnvelope    = "nJqzR4SnZk7iori1WcW3PGipUVU7TiwfP8HOiYD3HbJsRJmeDkazZawn31WYDO-OqWjYaq5oAR5l9xgLsoRbEgB-dmvjhiBGXg05YxP4CTyUfmq3i9tjWQ2oP7-AS4F9_uvNYZy2cxX4Gx3KlyzoJ69sToCGLqUODJBynaH2YmprhL6nI5kZgugKfoI84sKG8_mIyfIhuZrtGEQj1D1-Y8fhVRdm81N4vQEX-LQinvOp8k1mzT2hLT-MIt36LO3kAJ8t8v2rzFn5in564SZkjHLLApIzTYd8pEfuEx64zMx3LoC2QnfH1vSQnJnln3uKAR2dHv2T2kbWeaaGbC2W9uNrd7S-wa3Kt4ebRodccS2TDj4VvG18NzKbkCbVbWgdKp3yIC0XgQ"
)

func sessionVectorShare() SessionKeyShare {
	return SessionKeyShare{
		KeyID:      sdShareKeyID,
		WrappedKey: sdWrappedKey,
		EPK:        sdEPK,
		Alg:        "ECDH-ES+HKDF-SHA256+A256GCM",
		V:          2,
	}
}

func TestDecryptSession(t *testing.T) {
	t.Run("round-trip matches expected session data", func(t *testing.T) {
		data, err := DecryptSession(sessionVectorShare(), sdEnvelope, ecdhPrivKeyB64, ecdhPartnerID)
		if err != nil {
			t.Fatalf("DecryptSession() unexpected error: %v", err)
		}
		if data.VerifiedName != "Timothy Hooper" {
			t.Errorf("VerifiedName = %q, want %q", data.VerifiedName, "Timothy Hooper")
		}
		if data.NewAddress.Street != "42 Wallaby Way" {
			t.Errorf("NewAddress.Street = %q, want %q", data.NewAddress.Street, "42 Wallaby Way")
		}
		if data.AccountNumber != "EI-4821" {
			t.Errorf("AccountNumber = %q, want %q", data.AccountNumber, "EI-4821")
		}
		if data.IDVerificationRef != "ver_ref_9f8e7d6c5b4a3210" {
			t.Errorf("IDVerificationRef = %q, want ver_ref_9f8e7d6c5b4a3210", data.IDVerificationRef)
		}
		if len(data.KnownNames) != 2 || data.KnownNames[0] != "Tim Hooper" || data.KnownNames[1] != "Timmy Hooper" {
			t.Errorf("KnownNames = %v, want [Tim Hooper Timmy Hooper]", data.KnownNames)
		}
	})

	t.Run("wrong partner id fails auth tag", func(t *testing.T) {
		if _, err := DecryptSession(sessionVectorShare(), sdEnvelope, ecdhPrivKeyB64, "wrong-partner-id"); err == nil {
			t.Error("expected error for wrong partner id")
		}
	})

	t.Run("unsupported alg rejected", func(t *testing.T) {
		share := sessionVectorShare()
		share.Alg = "RSA-OAEP"
		if _, err := DecryptSession(share, sdEnvelope, ecdhPrivKeyB64, ecdhPartnerID); err == nil {
			t.Error("expected error for unsupported alg")
		}
	})

	t.Run("unsupported version rejected", func(t *testing.T) {
		share := sessionVectorShare()
		share.V = 99
		if _, err := DecryptSession(share, sdEnvelope, ecdhPrivKeyB64, ecdhPartnerID); err == nil {
			t.Error("expected error for unsupported version")
		}
	})

	t.Run("tampered envelope rejected", func(t *testing.T) {
		tampered := sdEnvelope[:len(sdEnvelope)-4] + "AAAA"
		if _, err := DecryptSession(sessionVectorShare(), tampered, ecdhPrivKeyB64, ecdhPartnerID); err == nil {
			t.Error("expected error for tampered envelope")
		}
	})
}

// ─── account.verify handler tests ────────────────────────────────────────────

type memStore struct{ seen map[string]bool }

func (m *memStore) Has(id string) bool { return m.seen[id] }
func (m *memStore) Set(id string)      { m.seen[id] = true }

// signAndHeaders signs body as the relay does: a dispatch id goes into the
// signed body as well as the header, unless the body already names one. It
// returns the body as sent.
func signAndHeaders(secret, body, dispatch string) (string, map[string]string) {
	body = bindDispatchForTest(body, dispatch)
	ts := fmt.Sprintf("%d", time.Now().Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "." + body))
	return body, map[string]string{
		"X-OneAddress-Timestamp": ts,
		"X-OneAddress-Signature": hex.EncodeToString(mac.Sum(nil)),
		"X-OneAddress-Dispatch":  dispatch,
	}
}

// bindDispatchForTest writes dispatch into a JSON object body that does not
// already carry a dispatch_id. Anything else comes back unchanged.
func bindDispatchForTest(body, dispatch string) string {
	if dispatch == "" {
		return body
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return body
	}
	if _, has := m["dispatch_id"]; has {
		return body
	}
	m["dispatch_id"] = dispatch
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return string(out)
}

func TestHandleAccountVerify(t *testing.T) {
	body, _ := json.Marshal(map[string]any{
		"event":      "account.verify",
		"version":    "2026.1",
		"partner_id": ecdhPartnerID,
		"user_id":    "guest:abc",
		"customer": map[string]any{
			"email":          "guest@test.io",
			"name":           "Tim Hooper",
			"known_names":    []string{"Timothy Hooper"},
			"account_number": "EI-4821",
		},
	})
	bodyStr := string(body)

	t.Run("invokes callback and returns status", func(t *testing.T) {
		var got AccountVerifyEvent
		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).WithRequireLoa(false).
			WithAccountVerify(func(e AccountVerifyEvent) (map[string]any, error) {
				got = e
				return map[string]any{"status": "match"}, nil
			})
		bodyStr, headers := signAndHeaders(tvSecret, bodyStr, "av-1")
		status, resp := h.Handle(bodyStr, headers)
		if status != 200 {
			t.Fatalf("status = %d, want 200", status)
		}
		if resp["status"] != "match" {
			t.Errorf("status field = %v, want match", resp["status"])
		}
		if got.UserID != "guest:abc" {
			t.Errorf("UserID = %q, want guest:abc", got.UserID)
		}
		if got.Customer.AccountNumber != "EI-4821" {
			t.Errorf("AccountNumber = %q, want EI-4821", got.Customer.AccountNumber)
		}
		if len(got.Customer.KnownNames) != 1 || got.Customer.KnownNames[0] != "Timothy Hooper" {
			t.Errorf("KnownNames = %v, want [Timothy Hooper]", got.Customer.KnownNames)
		}
	})

	t.Run("skipped when no callback", func(t *testing.T) {
		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).WithRequireLoa(false)
		bodyStr, headers := signAndHeaders(tvSecret, bodyStr, "av-2")
		status, resp := h.Handle(bodyStr, headers)
		if status != 200 || resp["skipped"] != true {
			t.Errorf("status=%d resp=%v, want 200 skipped", status, resp)
		}
	})
}

// ─── D5 address.updated handler tests ─────────────────────────────────────────

// d5UpdatedBody builds a D5 address.updated webhook body carrying the canonical
// session fixture as the per-partner envelope. When withLoa is true it also
// attaches a loa_encrypted block (reusing the same envelope+share fixture — it
// decrypts successfully, exercising the loa_ref path end-to-end).
func d5UpdatedBody(t *testing.T, withLoa bool) string {
	t.Helper()
	share := map[string]any{
		"key_id":      sdShareKeyID,
		"wrapped_key": sdWrappedKey,
		"epk":         sdEPK,
		"alg":         "ECDH-ES+HKDF-SHA256+A256GCM",
		"v":           2,
	}
	body := map[string]any{
		"event":              "address.updated",
		"oneaddress_version": "2026.1",
		"partner_id":         ecdhPartnerID,
		"id":                 "evt_d5_1",
		"session_envelope":   sdEnvelope,
		"session_key_share":  share,
	}
	if withLoa {
		body["loa_encrypted"] = map[string]any{
			"session_envelope":  sdEnvelope,
			"session_key_share": share,
		}
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal d5 body: %v", err)
	}
	return string(b)
}

func TestHandleD5AddressUpdated(t *testing.T) {
	t.Run("identity comes from decrypted envelope, not cleartext", func(t *testing.T) {
		bodyStr := d5UpdatedBody(t, false)
		var got UpdateEvent
		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(e UpdateEvent) error {
			got = e
			return nil
		}).WithRequireLoa(false)
		bodyStr, headers := signAndHeaders(tvSecret, bodyStr, "d5-1")
		status, resp := h.Handle(bodyStr, headers)
		if status != 200 || resp["ok"] != true {
			t.Fatalf("status=%d resp=%v, want 200 ok", status, resp)
		}
		if got.Customer.Name != "Timothy Hooper" {
			t.Errorf("Customer.Name = %q, want Timothy Hooper (from envelope)", got.Customer.Name)
		}
		if got.Customer.AccountNumber != "EI-4821" {
			t.Errorf("Customer.AccountNumber = %q, want EI-4821 (from envelope)", got.Customer.AccountNumber)
		}
		if got.Customer.Email != "" {
			t.Errorf("Customer.Email = %q, want empty (D5 carries no email)", got.Customer.Email)
		}
		if got.Address.Street != "42 Wallaby Way" {
			t.Errorf("Address.Street = %q, want 42 Wallaby Way", got.Address.Street)
		}
		if got.LoaRef != "" || got.D5LOA != nil {
			t.Errorf("expected no LOA when loa_encrypted absent; got ref=%q d5loa=%v", got.LoaRef, got.D5LOA)
		}
	})

	t.Run("loa_encrypted yields a populated loa_ref", func(t *testing.T) {
		bodyStr := v2Dispatch(t, "Timothy Hooper", "Timothy Hooper", ecdhPartnerID, nil, 4242, nil)
		var got UpdateEvent
		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(e UpdateEvent) error {
			got = e
			return nil
		}).WithRequireLoa(false)
		bodyStr, headers := signAndHeaders(tvSecret, bodyStr, "d5-2")
		status, _ := h.Handle(bodyStr, headers)
		if status != 200 {
			t.Fatalf("status = %d, want 200", status)
		}
		if got.D5LOA == nil {
			t.Fatal("D5LOA is nil, want a decrypted LOA")
		}
		if got.LoaRef == "" {
			t.Error("LoaRef is empty, want a populated ref")
		}
		// The ref must equal D5LoaRef of the decrypted LOA — proves the handler
		// computed it from the decrypted object, not a wire value.
		if want := D5LoaRef(*got.D5LOA); got.LoaRef != want {
			t.Errorf("LoaRef = %q, want %q (D5LoaRef of decrypted LOA)", got.LoaRef, want)
		}
	})

	t.Run("wrong partner id returns 500 retryable without invoking handler", func(t *testing.T) {
		bodyStr := d5UpdatedBody(t, false)
		called := false
		// partner_id in the body drives the HKDF info — override it to a value
		// that won't decrypt.
		var m map[string]any
		if err := json.Unmarshal([]byte(bodyStr), &m); err != nil {
			t.Fatal(err)
		}
		m["partner_id"] = "wrong-partner-id"
		b, _ := json.Marshal(m)
		bodyStr = string(b)

		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error {
			called = true
			return nil
		}).WithRequireLoa(false)
		bodyStr, headers := signAndHeaders(tvSecret, bodyStr, "d5-3")
		// S-M2: a decrypt failure must return 500 (retryable) so a transient
		// fault isn't turned into permanent non-delivery — unified with the
		// TS/Java/C# SDKs.
		status, resp := h.Handle(bodyStr, headers)
		if status != 500 {
			t.Errorf("status = %d, want 500 (retryable on decrypt failure)", status)
		}
		if called {
			t.Error("onUpdate was invoked despite decryption failure")
		}
		if resp["error"] == nil {
			t.Errorf("expected an error body, got %v", resp)
		}
	})
}

func TestHandleIdempotency(t *testing.T) {
	body, _ := json.Marshal(map[string]any{
		"event":      "account.verify",
		"version":    "2026.1",
		"partner_id": ecdhPartnerID,
		"customer":   map[string]any{"name": "Tim"},
	})
	bodyStr := string(body)
	calls := 0
	store := &memStore{seen: map[string]bool{}}
	h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).WithRequireLoa(false).
		WithAccountVerify(func(AccountVerifyEvent) (map[string]any, error) {
			calls++
			return map[string]any{"status": "match"}, nil
		}).
		WithIdempotencyStore(store)

	bodyStr, headers := signAndHeaders(tvSecret, bodyStr, "dup-1")
	h.Handle(bodyStr, headers)
	bodyStr, headers2 := signAndHeaders(tvSecret, bodyStr, "dup-1")
	_, resp := h.Handle(bodyStr, headers2)
	if resp["duplicate"] != true {
		t.Errorf("second delivery resp = %v, want duplicate:true", resp)
	}
	if calls != 1 {
		t.Errorf("callback invoked %d times, want 1", calls)
	}
}

// ─── Address helper tests ─────────────────────────────────────────────────────

func TestValidateAddress(t *testing.T) {
	full := map[string]any{"street": "42 Collins St", "suburb": "Melbourne", "state": "VIC", "postcode": "3000", "country": "AU"}
	if err := ValidateAddress(full); err != nil {
		t.Errorf("ValidateAddress(full) = %v, want nil", err)
	}
	for _, f := range []string{"street", "suburb", "state", "postcode", "country"} {
		bad := map[string]any{}
		for k, v := range full {
			if k != f {
				bad[k] = v
			}
		}
		if err := ValidateAddress(bad); err == nil {
			t.Errorf("ValidateAddress(missing %q) = nil, want error", f)
		}
	}
}

func TestCompareAddresses(t *testing.T) {
	cases := []struct {
		name string
		a, b ComparableAddress
		want bool
	}{
		{"suffix abbreviation", ComparableAddress{Street: "42 Collins Street", Suburb: "Melbourne", State: "VIC", Postcode: "3000", Country: "AU"}, ComparableAddress{Street: "42 collins st", Suburb: "melbourne", State: "vic", Postcode: "3000", Country: "au"}, true},
		{"postcode leading zero", ComparableAddress{Street: "1 A St", Suburb: "Darwin", State: "NT", Postcode: "0800"}, ComparableAddress{Street: "1 A St", Suburb: "Darwin", State: "NT", Postcode: "800"}, true},
		{"different suburb", ComparableAddress{Street: "1 A St", Suburb: "Sydney", State: "NSW", Postcode: "2000"}, ComparableAddress{Street: "1 A St", Suburb: "Melbourne", State: "NSW", Postcode: "2000"}, false},
		{"country optional", ComparableAddress{Street: "1 A St", Suburb: "Sydney", State: "NSW", Postcode: "2000", Country: "AU"}, ComparableAddress{Street: "1 A St", Suburb: "Sydney", State: "NSW", Postcode: "2000"}, true},
		{"country mismatch", ComparableAddress{Street: "1 A St", Suburb: "Sydney", State: "NSW", Postcode: "2000", Country: "AU"}, ComparableAddress{Street: "1 A St", Suburb: "Sydney", State: "NSW", Postcode: "2000", Country: "NZ"}, false},
		{"address_line1 alias", ComparableAddress{AddressLine1: "42 Collins St", Suburb: "Melbourne", State: "VIC", Postcode: "3000"}, ComparableAddress{Street: "42 Collins Street", Suburb: "Melbourne", State: "VIC", Postcode: "3000"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CompareAddresses(tc.a, tc.b); got != tc.want {
				t.Errorf("CompareAddresses() = %v, want %v", got, tc.want)
			}
		})
	}
}
