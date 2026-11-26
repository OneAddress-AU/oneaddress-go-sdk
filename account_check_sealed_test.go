package oneaddress

// account.verify opens customer_encrypted in both shapes (20 Nov 2026). An
// ECDH key gets the legacy single blob; an RSA-OAEP or X-Wing key gets the
// session shape loa_encrypted uses. Driven through the real handler against
// account_check_sealed, the vectors all five SDKs read.

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

type accountCheckCase struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Shape       string `json:"shape"`
	PartnerID   string `json:"partner_id"`
	KeyVector   struct {
		Group string `json:"group"`
		ID    string `json:"id"`
	} `json:"key_vector"`
	CustomerEncrypted map[string]any `json:"customer_encrypted"`
	ExpectedCustomer  struct {
		Name          string   `json:"name"`
		KnownNames    []string `json:"known_names"`
		AccountNumber string   `json:"account_number"`
	} `json:"expected_customer"`
}

// loadAccountCheckCases returns the cases and, for each, the private key its
// key_vector names: PKCS#8 base64, or the 32-byte X-Wing seed.
func loadAccountCheckCases(t *testing.T) ([]accountCheckCase, map[string]string) {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	var cases []accountCheckCase
	if err := json.Unmarshal(doc["account_check_sealed"], &cases); err != nil {
		t.Fatalf("parse account_check_sealed: %v", err)
	}
	keys := map[string]string{}
	for _, c := range cases {
		var group []map[string]any
		if err := json.Unmarshal(doc[c.KeyVector.Group], &group); err != nil {
			t.Fatalf("%s: parse key group %q: %v", c.ID, c.KeyVector.Group, err)
		}
		for _, v := range group {
			if v["id"] != c.KeyVector.ID {
				continue
			}
			if k, ok := v["partner_private_key_pkcs8_b64"].(string); ok && k != "" {
				keys[c.ID] = k
			} else if k, ok := v["partner_private_key_xwing_seed_b64"].(string); ok && k != "" {
				keys[c.ID] = k
			}
		}
		if keys[c.ID] == "" {
			t.Fatalf("%s: no private key at %s/%s", c.ID, c.KeyVector.Group, c.KeyVector.ID)
		}
	}
	return cases, keys
}

func accountCheckCaseByID(t *testing.T, cases []accountCheckCase, id string) accountCheckCase {
	t.Helper()
	for _, c := range cases {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no account_check_sealed case %q", id)
	return accountCheckCase{}
}

// answerAccountCheck signs an account.verify carrying the case's
// customer_encrypted and drives it through Handle. seen is nil when the
// callback never ran.
func answerAccountCheck(t *testing.T, c accountCheckCase, key string, ops PrivateKeyOperations) (int, map[string]any, *Customer) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"event":              "account.verify",
		"oneaddress_version": "2026.1",
		"partner_id":         c.PartnerID,
		"user_id":            "subject-1",
		"timestamp":          time.Now().UTC().Format(time.RFC3339),
		"customer_encrypted": c.CustomerEncrypted,
	})
	if err != nil {
		t.Fatal(err)
	}
	var seen *Customer
	h := NewHandler(tvSecret, key, func(UpdateEvent) error { return nil }).WithRequireLoa(false).
		WithAccountVerify(func(e AccountVerifyEvent) (map[string]any, error) {
			cust := e.Customer
			seen = &cust
			return map[string]any{"status": "match"}, nil
		})
	if ops != nil {
		h = h.WithPrivateKeyOperations(ops)
	}
	_, headers := signAndHeaders(tvSecret, string(body), "acs-"+c.ID)
	status, resp := h.Handle(string(body), headers)
	return status, resp, seen
}

func assertExpectedCustomer(t *testing.T, c accountCheckCase, seen *Customer) {
	t.Helper()
	if seen == nil {
		t.Fatal("account-verify callback never ran")
	}
	want := c.ExpectedCustomer
	if seen.Name != want.Name {
		t.Errorf("Name = %q, want %q", seen.Name, want.Name)
	}
	if !reflect.DeepEqual(seen.KnownNames, want.KnownNames) {
		t.Errorf("KnownNames = %v, want %v", seen.KnownNames, want.KnownNames)
	}
	if seen.AccountNumber != want.AccountNumber {
		t.Errorf("AccountNumber = %q, want %q", seen.AccountNumber, want.AccountNumber)
	}
}

func TestAccountCheckSealedThroughHandler(t *testing.T) {
	cases, keys := loadAccountCheckCases(t)

	t.Run("has the four cases, two of them RSA-OAEP and X-Wing", func(t *testing.T) {
		var ids []string
		for _, c := range cases {
			ids = append(ids, c.ID)
		}
		want := []string{"account-check-ecdh-legacy", "account-check-rsa", "account-check-xwing", "account-check-ecdh-session"}
		if !reflect.DeepEqual(ids, want) {
			t.Fatalf("cases = %v, want %v", ids, want)
		}
	})

	for _, c := range cases {
		c := c
		t.Run(c.ID, func(t *testing.T) {
			if got := isSessionSealed(c.CustomerEncrypted); got != (c.Shape == "session") {
				t.Errorf("isSessionSealed = %v for a %q case", got, c.Shape)
			}
			status, resp, seen := answerAccountCheck(t, c, keys[c.ID], nil)
			if status != 200 || resp["status"] != "match" {
				t.Fatalf("status=%d resp=%v, want 200 match", status, resp)
			}
			assertExpectedCustomer(t, c, seen)
		})
	}

	t.Run("opens the session shape through a delegate that never releases the key", func(t *testing.T) {
		c := accountCheckCaseByID(t, cases, "account-check-rsa")
		d := &rsaDelegate{pkcs8B64: keys[c.ID]}
		status, resp, seen := answerAccountCheck(t, c, "", d)
		if status != 200 || resp["status"] != "match" {
			t.Fatalf("status=%d resp=%v, want 200 match", status, resp)
		}
		if d.calls != 1 {
			t.Errorf("DecryptRSAOAEP called %d times, want 1", d.calls)
		}
		assertExpectedCustomer(t, c, seen)
	})

	t.Run("answers 500, never a verdict, when the session shape will not open", func(t *testing.T) {
		c := accountCheckCaseByID(t, cases, "account-check-xwing")
		env, _ := c.CustomerEncrypted["session_envelope"].(string)
		tampered := env[:len(env)-4] + "AAAA"
		if tampered == env {
			t.Fatal("tamper changed nothing")
		}
		sealed := map[string]any{}
		for k, v := range c.CustomerEncrypted {
			sealed[k] = v
		}
		sealed["session_envelope"] = tampered
		c.CustomerEncrypted = sealed
		status, _, seen := answerAccountCheck(t, c, keys[c.ID], nil)
		if status != 500 {
			t.Errorf("status = %d, want 500", status)
		}
		if seen != nil {
			t.Errorf("callback ran with %+v, want it never called", *seen)
		}
	})

	t.Run("the legacy shape is still refused by name under a delegate", func(t *testing.T) {
		c := accountCheckCaseByID(t, cases, "account-check-ecdh-legacy")
		d := &ecdhDelegate{pkcs8B64: keys[c.ID]}
		status, resp, seen := answerAccountCheck(t, c, "", d)
		msg, _ := resp["error"].(string)
		if status != 500 || !strings.Contains(msg, `"test-ecdh"`) || !strings.Contains(msg, "session envelopes only") {
			t.Errorf("status=%d resp=%v, want 500 naming the delegate", status, resp)
		}
		if d.calls != 0 || seen != nil {
			t.Errorf("delegate called %d times, callback ran=%v; want neither", d.calls, seen != nil)
		}
	})
}
