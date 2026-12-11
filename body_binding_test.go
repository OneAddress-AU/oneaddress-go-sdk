package oneaddress

// The checks against the signed body (10 Dec 2026): the kinds the body lists
// cover the envelope, a D5 dispatch id travels inside the HMAC, and one update
// applies once whatever dispatch id it arrives under.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func phonePlaintext() map[string]any {
	pt := sessionPlaintext("u-1")
	delete(pt, "new_address")
	pt["update_types"] = []string{"phone"}
	pt["new_phone"] = "+61412345678"
	return pt
}

func withBody(t *testing.T, body string, set map[string]any) string {
	t.Helper()
	m := map[string]any{}
	if err := jsonUnmarshalString(body, &m); err != nil {
		t.Fatal(err)
	}
	for k, v := range set {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return string(mustJSON(t, m))
}

func phoneHandler(f func(UpdateEvent) error) *Handler {
	return plainHandler(f).WithAcceptedUpdateTypes("phone")
}

func TestBodyKindsCoverTheEnvelope(t *testing.T) {
	t.Run("an envelope sealing a kind the body does not list is refused", func(t *testing.T) {
		body := withBody(t, d5Body(t, phonePlaintext(), nil), map[string]any{"update_types": []string{"address"}})
		r := runParity(t, phoneHandler, body)
		if r.status != 422 || r.resp["error"] != "update_types_exceed_body" || r.calls != 0 {
			t.Fatalf("status=%d resp=%v calls=%d, want 422 update_types_exceed_body", r.status, r.resp, r.calls)
		}
	})
	t.Run("a body without the field means address only", func(t *testing.T) {
		body := withBody(t, d5Body(t, phonePlaintext(), nil), map[string]any{"update_types": nil})
		r := runParity(t, phoneHandler, body)
		if r.status != 422 || r.resp["error"] != "update_types_exceed_body" {
			t.Fatalf("status=%d resp=%v, want 422 update_types_exceed_body", r.status, r.resp)
		}
		r = runParity(t, plainHandler, d5Body(t, sessionPlaintext("u-1"), nil))
		if r.status != 200 || r.calls != 1 {
			t.Fatalf("address-only with no body field: status=%d resp=%v, want 200", r.status, r.resp)
		}
	})
	t.Run("a body list of unknown kinds is refused", func(t *testing.T) {
		body := withBody(t, d5Body(t, sessionPlaintext("u-1"), nil), map[string]any{"update_types": []string{"fax"}})
		r := runParity(t, plainHandler, body)
		if r.status != 422 || r.resp["error"] != "invalid_update_types" || r.calls != 0 {
			t.Fatalf("status=%d resp=%v, want 422 invalid_update_types", r.status, r.resp)
		}
	})
	t.Run("a body that lists the sealed kinds is delivered", func(t *testing.T) {
		r := runParity(t, phoneHandler, d5Body(t, phonePlaintext(), nil))
		if r.status != 200 || r.calls != 1 || r.event.NewPhone != "+61412345678" {
			t.Fatalf("status=%d resp=%v phone=%q, want 200", r.status, r.resp, r.event.NewPhone)
		}
	})
}

func TestDispatchIDMustBeSigned(t *testing.T) {
	body := d5Body(t, sessionPlaintext("u-1"), nil)
	_, headers := signAndHeaders(tvSecret, body, "")
	headers["X-OneAddress-Dispatch"] = "991"
	calls := 0
	status, resp := plainHandler(func(UpdateEvent) error { calls++; return nil }).Handle(body, headers)
	if status != 400 || resp["error"] != "dispatch_id_unsigned" || calls != 0 {
		t.Fatalf("status=%d resp=%v calls=%d, want 400 dispatch_id_unsigned", status, resp, calls)
	}
}

func TestOneUpdateAppliesOnce(t *testing.T) {
	body := withBody(t, d5Body(t, sessionPlaintext("u-1"), nil), map[string]any{"update_id": 4242})

	t.Run("a replay under a fresh dispatch id is a duplicate", func(t *testing.T) {
		store := NewMemoryIdempotencyStore(time.Minute)
		calls := 0
		h := plainHandler(func(UpdateEvent) error { calls++; return nil }).WithIdempotencyStore(store)
		sent, headers := signAndHeaders(tvSecret, body, "101")
		if status, resp := h.Handle(sent, headers); status != 200 || resp["duplicate"] == true {
			t.Fatalf("first: status=%d resp=%v", status, resp)
		}
		sent, headers = signAndHeaders(tvSecret, body, "102")
		status, resp := h.Handle(sent, headers)
		if status != 200 || resp["duplicate"] != true || calls != 1 {
			t.Fatalf("replay: status=%d resp=%v calls=%d, want 200 duplicate and one apply", status, resp, calls)
		}
		// The replay's own dispatch id is given back, not recorded.
		if store.Claim("102") != ClaimFresh {
			t.Fatal("the replay's dispatch id was left claimed")
		}
	})
	t.Run("a second account at the same partner is applied", func(t *testing.T) {
		// Each account's copy is sealed on its own, so the envelopes differ.
		other := withBody(t, d5Body(t, sessionPlaintext("u-1"), nil), map[string]any{"update_id": 4242})
		store := NewMemoryIdempotencyStore(time.Minute)
		calls := 0
		h := plainHandler(func(UpdateEvent) error { calls++; return nil }).WithIdempotencyStore(store)
		sent, headers := signAndHeaders(tvSecret, body, "151")
		h.Handle(sent, headers)
		sent, headers = signAndHeaders(tvSecret, other, "152")
		status, resp := h.Handle(sent, headers)
		if status != 200 || resp["duplicate"] == true || calls != 2 {
			t.Fatalf("status=%d resp=%v calls=%d, want both accounts applied", status, resp, calls)
		}
	})
	t.Run("a legacy store sees the update too", func(t *testing.T) {
		store := &memStore{seen: map[string]bool{}}
		calls := 0
		h := plainHandler(func(UpdateEvent) error { calls++; return nil }).WithIdempotencyStore(store)
		sent, headers := signAndHeaders(tvSecret, body, "201")
		h.Handle(sent, headers)
		sent, headers = signAndHeaders(tvSecret, body, "202")
		status, resp := h.Handle(sent, headers)
		if status != 200 || resp["duplicate"] != true || calls != 1 {
			t.Fatalf("status=%d resp=%v calls=%d, want 200 duplicate", status, resp, calls)
		}
	})
	t.Run("a failed apply gives the update back", func(t *testing.T) {
		store := NewMemoryIdempotencyStore(time.Minute)
		fail := true
		calls := 0
		h := plainHandler(func(UpdateEvent) error {
			calls++
			if fail {
				return errTestApply
			}
			return nil
		}).WithIdempotencyStore(store)
		sent, headers := signAndHeaders(tvSecret, body, "301")
		if status, _ := h.Handle(sent, headers); status != 500 {
			t.Fatalf("failing apply: status=%d, want 500", status)
		}
		fail = false
		sent, headers = signAndHeaders(tvSecret, body, "302")
		if status, resp := h.Handle(sent, headers); status != 200 || resp["duplicate"] == true || calls != 2 {
			t.Fatalf("retry: status=%d resp=%v calls=%d, want a fresh apply", status, resp, calls)
		}
	})
}

func TestUpdateIdempotencyKey(t *testing.T) {
	eSum, fSum := sha256.Sum256([]byte("e")), sha256.Sum256([]byte("f"))
	eHash, fHash := hex.EncodeToString(eSum[:]), hex.EncodeToString(fSum[:])
	cases := []struct {
		body map[string]any
		want string
	}{
		{map[string]any{"event": "address.updated", "session_envelope": "e", "update_id": float64(42)}, "update:42:" + eHash},
		{map[string]any{"event": "contact.updated", "session_envelope": "e", "update_id": "ab12"}, "update:ab12:" + eHash},
		{map[string]any{"event": "contact.updated", "session_envelope": "f", "update_id": "ab12"}, "update:ab12:" + fHash},
		{map[string]any{"event": "address.updated", "session_envelope": "e", "update_id": 1.5}, ""},
		{map[string]any{"event": "address.updated", "session_envelope": "e", "update_id": ""}, ""},
		{map[string]any{"event": "address.updated", "update_id": float64(42)}, ""},
		{map[string]any{"event": "address.test", "session_envelope": "e", "update_id": float64(42)}, ""},
	}
	for _, c := range cases {
		if got := UpdateIdempotencyKey(c.body); got != c.want {
			t.Errorf("%v: got %q, want %q", c.body, got, c.want)
		}
	}
}

func TestTestRecordMustAnswerItsOwnTest(t *testing.T) {
	body := sealedTestBody(t, nil)
	body = withBody(t, body, map[string]any{"verification_id": "another-test"})
	ran := false
	h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).
		WithRequireLoa(false).
		WithTest(func(TestEvent) error { ran = true; return nil })
	sent, headers := signAndHeaders(tvSecret, body, "")
	status, resp := h.Handle(sent, headers)
	if status != 422 || resp["error"] != "test_envelope_unbound" || ran {
		t.Fatalf("status=%d resp=%v ran=%v, want 422 test_envelope_unbound and no callback", status, resp, ran)
	}
	if _, ok := resp[VerificationCommitmentField]; ok {
		t.Fatal("a commitment was returned for a record sealed for another test")
	}
}

var errTestApply = errorString("apply failed")

type errorString string

func (e errorString) Error() string { return string(e) }

func jsonUnmarshalString(s string, v any) error { return json.Unmarshal([]byte(s), v) }
