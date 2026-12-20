package oneaddress

// The connection-verification commitment (3 Nov 2026): the shared
// verification_commitment vectors, and the Handler's address.test reply keyed
// with the secret that verified the request. Mirrors the TypeScript SDK.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

type commitmentVectors struct {
	VerificationCommitment struct {
		Secret string `json:"secret"`
		Cases  []struct {
			ID             string         `json:"id"`
			VerificationID string         `json:"verification_id"`
			Index          int            `json:"index"`
			Record         map[string]any `json:"record"`
			Canonical      string         `json:"canonical"`
			Expected       string         `json:"expected_commitment"`
		} `json:"cases"`
	} `json:"verification_commitment"`
}

func TestVerificationCommitmentVectors(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatal(err)
	}
	var v commitmentVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	vc := v.VerificationCommitment
	if len(vc.Cases) != 3 {
		t.Fatalf("want 3 verification_commitment cases, got %d", len(vc.Cases))
	}
	for _, c := range vc.Cases {
		t.Run(c.ID, func(t *testing.T) {
			rec := VerificationCommitmentRecord{
				Name: c.Record["name"], Street: c.Record["street"], Suburb: c.Record["suburb"],
				State: c.Record["state"], Postcode: c.Record["postcode"], Country: c.Record["country"],
			}
			got, err := VerificationCommitmentString(c.VerificationID, c.Index, rec)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.Canonical {
				t.Errorf("canonical = %q, want %q", got, c.Canonical)
			}
			commitment, err := ComputeVerificationCommitment(vc.Secret, c.VerificationID, c.Index, rec)
			if err != nil {
				t.Fatal(err)
			}
			if commitment != c.Expected {
				t.Errorf("commitment = %s, want %s", commitment, c.Expected)
			}
		})
	}
}

func TestVerificationCommitmentRefusals(t *testing.T) {
	for _, idx := range []int{0, -1} {
		if _, err := VerificationCommitmentString("v", idx, VerificationCommitmentRecord{}); err == nil {
			t.Errorf("index %d accepted", idx)
		}
	}
	if _, err := ComputeVerificationCommitment("", "v", 1, VerificationCommitmentRecord{}); err == nil {
		t.Error("empty secret accepted")
	}
	if got := NormaliseCommitmentField(" a "); got != " a " {
		t.Errorf("NBSP treated as whitespace: %q", got)
	}
}

func TestMatchingWebhookSecret(t *testing.T) {
	body, ts := `{"a":1}`, "1700000000"
	sign := func(secret string) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "." + body))
		return hex.EncodeToString(mac.Sum(nil))
	}
	curr, prev := "whsec_current", "whsec_previous"
	future, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)

	if s, ok := MatchingWebhookSecret(body, ts, sign(curr), curr, &prev, &future); !ok || s != curr {
		t.Errorf("current: got %q %v", s, ok)
	}
	if s, ok := MatchingWebhookSecret(body, ts, sign(prev), curr, &prev, &future); !ok || s != prev {
		t.Errorf("previous in grace: got %q %v", s, ok)
	}
	if _, ok := MatchingWebhookSecret(body, ts, sign(prev), curr, &prev, &past); ok {
		t.Error("previous after grace accepted")
	}
	if _, ok := MatchingWebhookSecret(body, ts, sign("other"), curr, &prev, &future); ok {
		t.Error("unknown secret accepted")
	}
}

// relayCommitment is what the relay computes over the record it sealed,
// written out independently of the SDK's builder.
func relayCommitment(secret, canonical string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// sealedTestBody seals a relay-style fabricated record and wraps it in an
// address.test body. extra fields override or remove body fields (nil removes).
func sealedTestBody(t *testing.T, extra map[string]any) string {
	t.Helper()
	// Sealed for the test it answers, as the portal seals it.
	verificationID := "7f3c2a10-5b6e-4d8a-9c1f-2e4b6a8d0c12"
	if id, ok := extra["verification_id"].(string); ok {
		verificationID = id
	}
	share, envelope := sealSession(t, mustJSON(t, map[string]any{
		"v":             2,
		"verified_name": "  TEST\tSarah   Mitchell ",
		"new_address": map[string]any{
			"street": "14 Rosewood\r\nDrive", "suburb": "Newtown", "state": "NSW", "postcode": "2042", "country": "AU",
		},
		"account_number":       "TEST-0001",
		"test_verification_id": verificationID,
	}))
	body := map[string]any{
		"event":              "address.test",
		"oneaddress_version": "2026.1",
		"partner_id":         ecdhPartnerID,
		"session_envelope":   envelope,
		"session_key_share":  share,
		"index":              2,
		"total":              5,
		"verification_id":    "7f3c2a10-5b6e-4d8a-9c1f-2e4b6a8d0c12",
	}
	for k, val := range extra {
		if val == nil {
			delete(body, k)
		} else {
			body[k] = val
		}
	}
	return string(mustJSON(t, body))
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const sealedTestCanonical = "oa-verify.v1\n7f3c2a10-5b6e-4d8a-9c1f-2e4b6a8d0c12\n2\nTEST Sarah Mitchell\n14 Rosewood Drive\nNewtown\nNSW\n2042\nAU"

func TestHandlerAddressTestCommitment(t *testing.T) {
	testHandler := func(secret string) *Handler {
		return NewHandler(secret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).
			WithRequireLoa(false).
			WithTest(func(TestEvent) error { return nil })
	}

	t.Run("an indexed address.test carries the commitment the relay computes", func(t *testing.T) {
		body := sealedTestBody(t, nil)
		body, headers := signAndHeaders(tvSecret, body, "")
		status, resp := testHandler(tvSecret).Handle(body, headers)
		if status != 200 {
			t.Fatalf("status = %d (%v)", status, resp)
		}
		if resp["verification"] != true || resp["index"] != 2 {
			t.Errorf("resp = %v", resp)
		}
		if want := relayCommitment(tvSecret, sealedTestCanonical); resp["commitment"] != want {
			t.Errorf("commitment = %v, want %s", resp["commitment"], want)
		}
	})

	t.Run("inside the grace window it is keyed with the previous secret that matched", func(t *testing.T) {
		body := sealedTestBody(t, nil)
		body, headers := signAndHeaders(tvSecret, body, "")
		h := testHandler("whsec_rotated_new_secret").WithGraceSecret(tvSecret, time.Now().Add(time.Hour))
		status, resp := h.Handle(body, headers)
		if status != 200 {
			t.Fatalf("status = %d (%v)", status, resp)
		}
		if want := relayCommitment(tvSecret, sealedTestCanonical); resp["commitment"] != want {
			t.Errorf("commitment = %v, want %s (keyed with the previous secret)", resp["commitment"], want)
		}
	})

	for name, extra := range map[string]map[string]any{
		"no index":                 {"index": nil},
		"a fractional index":       {"index": 2.5},
		"a zero index":             {"index": 0},
		"no verification_id":       {"verification_id": nil},
		"an empty verification_id": {"verification_id": ""},
	} {
		t.Run(name+" means no commitment", func(t *testing.T) {
			body := sealedTestBody(t, extra)
			body, headers := signAndHeaders(tvSecret, body, "")
			status, resp := testHandler(tvSecret).Handle(body, headers)
			if status != 200 || resp["verification"] != true {
				t.Fatalf("status = %d (%v)", status, resp)
			}
			if _, has := resp["commitment"]; has {
				t.Errorf("commitment present: %v", resp)
			}
		})
	}
}
