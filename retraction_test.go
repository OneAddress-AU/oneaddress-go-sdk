package oneaddress

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// update.retracted: OneAddress telling a recipient to disregard an update it
// already delivered. The relay reads retracted: true in the 200 body as the
// acknowledgement, so these are the whole contract: wired and returns nil is
// 200 retracted; an error is 500 (retried); unwired is 200 skipped without
// retracted; malformed is 400 and the callback never runs. Mirrors
// packages/partner-sdk/src/retraction.test.ts.

func retractionBody(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	b := map[string]any{
		"event":              "update.retracted",
		"oneaddress_version": "2026.1",
		"partner_id":         ecdhPartnerID,
		"timestamp":          time.Now().UTC().Format(time.RFC3339),
		"dispatch_id":        "retract-12",
		"action":             "disregard",
		"reason":             "suspected_fraud",
		"retracts":           map[string]any{"dispatch_id": "4321", "update_id": float64(1<<41 + 9)},
	}
	if mutate != nil {
		mutate(b)
	}
	out, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestRetractionAcknowledged(t *testing.T) {
	var got []RetractionEvent
	updates := 0
	h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { updates++; return nil }).
		WithRequireLoa(false).
		WithIdempotencyStore(NewMemoryIdempotencyStore(0)).
		WithRetraction(func(e RetractionEvent) error { got = append(got, e); return nil })
	body := retractionBody(t, nil)
	body, headers := signAndHeaders(tvSecret, body, "retract-12")
	status, resp := h.Handle(body, headers)
	if status != 200 || resp["retracted"] != true {
		t.Fatalf("status %d resp %v, want 200 retracted", status, resp)
	}
	if updates != 0 || len(got) != 1 {
		t.Fatalf("updates %d retractions %d", updates, len(got))
	}
	e := got[0]
	if e.DispatchID != "retract-12" || e.RetractsDispatchID != "4321" || !e.HasRetractsUpdateID || e.RetractsUpdateID != 1<<41+9 || e.Reason != "suspected_fraud" {
		t.Errorf("event = %+v", e)
	}
	// A repeat is a duplicate and does not run the callback again.
	body, headers = signAndHeaders(tvSecret, body, "retract-12")
	status, resp = h.Handle(body, headers)
	if status != 200 || resp["duplicate"] != true || len(got) != 1 {
		t.Errorf("repeat: status %d resp %v calls %d", status, resp, len(got))
	}
}

func TestRetractionErrorIsRetried(t *testing.T) {
	calls := 0
	h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).
		WithRequireLoa(false).
		WithIdempotencyStore(NewMemoryIdempotencyStore(0)).
		WithRetraction(func(RetractionEvent) error {
			calls++
			if calls == 1 {
				return errors.New("db down")
			}
			return nil
		})
	body := retractionBody(t, nil)
	body, headers := signAndHeaders(tvSecret, body, "retract-12")
	if status, _ := h.Handle(body, headers); status != 500 {
		t.Fatalf("status %d, want 500", status)
	}
	body, headers = signAndHeaders(tvSecret, body, "retract-12")
	if status, resp := h.Handle(body, headers); status != 200 || resp["retracted"] != true {
		t.Fatalf("retry: %d %v", status, resp)
	}
}

func TestRetractionUnwiredIsNotAcknowledged(t *testing.T) {
	h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).WithRequireLoa(false)
	body := retractionBody(t, nil)
	body, headers := signAndHeaders(tvSecret, body, "retract-12")
	status, resp := h.Handle(body, headers)
	if status != 200 || resp["skipped"] != true || resp["missing_callback"] != "WithRetraction" {
		t.Fatalf("status %d resp %v", status, resp)
	}
	if _, ok := resp["retracted"]; ok {
		t.Errorf("unwired reply must not say retracted: %v", resp)
	}
}

func TestRetractionMalformed(t *testing.T) {
	calls := 0
	h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).
		WithRequireLoa(false).
		WithRetraction(func(RetractionEvent) error { calls++; return nil })
	cases := []func(map[string]any){
		func(b map[string]any) { b["retracts"] = map[string]any{"update_id": 5.0} },
		func(b map[string]any) { b["retracts"] = map[string]any{"dispatch_id": "1", "update_id": "5"} },
		func(b map[string]any) { b["retracts"] = map[string]any{"dispatch_id": "1"} },
		func(b map[string]any) { b["reason"] = "because" },
		func(b map[string]any) { b["action"] = "delete" },
		func(b map[string]any) { delete(b, "retracts") },
	}
	for i, m := range cases {
		body := retractionBody(t, m)
		body, headers := signAndHeaders(tvSecret, body, "retract-12")
		if status, _ := h.Handle(body, headers); status != 400 {
			t.Errorf("case %d: status %d, want 400", i, status)
		}
	}
	if calls != 0 {
		t.Errorf("callback ran %d times on malformed bodies", calls)
	}
}

func TestRetractionNullUpdateID(t *testing.T) {
	var got RetractionEvent
	h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).
		WithRequireLoa(false).
		WithRetraction(func(e RetractionEvent) error { got = e; return nil })
	body := retractionBody(t, func(b map[string]any) { b["retracts"] = map[string]any{"dispatch_id": "9", "update_id": nil} })
	body, headers := signAndHeaders(tvSecret, body, "retract-12")
	if status, _ := h.Handle(body, headers); status != 200 {
		t.Fatalf("status %d", status)
	}
	if got.HasRetractsUpdateID {
		t.Errorf("legacy null update_id read as present: %+v", got)
	}
}

func TestRetractionBadSignature(t *testing.T) {
	calls := 0
	h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).
		WithRequireLoa(false).
		WithRetraction(func(RetractionEvent) error { calls++; return nil })
	body := retractionBody(t, nil)
	body, headers := signAndHeaders("wrong", body, "retract-12")
	if status, _ := h.Handle(body, headers); status != 401 {
		t.Errorf("status %d, want 401", status)
	}
	if calls != 0 {
		t.Error("callback ran on a bad signature")
	}
}
