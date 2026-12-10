package oneaddress

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

// The capability declaration, enforced against the REAL multi-kind vectors.
//
// session-multi-2 is a phone-only envelope sealed to the same partner and key
// as session-d5-1, which is exactly the shape a receiver that declared
// address-only must refuse, and the shape one that declared phone must deliver
// with NewPhone set and no address. session-multi-1 carries all three kinds.
//
// Same cases as the TypeScript and Python SDKs' vector tests, so the five
// implementations answer a phone-only dispatch the same way.

const autSecret = "whsec_test_conformance_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // NOSONAR

type autMemStore struct{ seen map[string]bool }

func (s *autMemStore) Has(id string) bool { return s.seen[id] }
func (s *autMemStore) Set(id string)      { s.seen[id] = true }

// autSigned builds a signed D5 body for the given vector and event name.
func autSigned(t *testing.T, v multiVectorFile, vectorID, event string) (body string, headers map[string]string) {
	t.Helper()
	share, env, key, pid := findMulti(t, v, vectorID)
	// The relay lists in the signed body the kinds it sealed.
	sealed, err := DecryptSession(share, env, key, pid)
	if err != nil {
		t.Fatalf("decrypt vector: %v", err)
	}
	now := time.Now()
	ts := strconv.FormatInt(now.Unix(), 10)
	// The D5 body the relay actually sends. NOT the header's shape: `ts` above is
	// epoch seconds for `X-OneAddress-Timestamp`, while the BODY's `timestamp` is
	// ISO 8601. This fixture sent the header's format in the body, carried
	// `version` and `encryption_status` (legacy `address_encrypted`-shape fields
	// that never appear beside a `session_envelope`), always carried `id` (which
	// the relay sends only on a key-crossover copy), and omitted `update_id`,
	// `user_id`, `key_share_expiry`, `id_verification` and `stripe_session_id`.
	// Contract: packages/protocol/src/d5-body.ts.
	raw, err := json.Marshal(map[string]any{
		"event":              event,
		"oneaddress_version": "2026.1",
		"update_id":          48213,
		"partner_id":         pid,
		"user_id":            "test:consumer",
		"timestamp":          now.UTC().Format(time.RFC3339Nano),
		"session_envelope":   env,
		"session_key_share":  share,
		"key_share_expiry":   now.UTC().AddDate(0, 0, 90).Format(time.RFC3339Nano),
		"id_verification": map[string]any{
			"method":      "identity_document",
			"verified_at": now.UTC().Format(time.RFC3339Nano),
			"verified":    true,
			"platform":    "oneaddress/v1",
		},
		"stripe_session_id": nil,
		"update_types":      sealed.Types(),
		"dispatch_id":       "dispatch-" + vectorID,
	})
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	body = string(raw)
	headers = map[string]string{
		"X-OneAddress-Timestamp": ts,
		"X-OneAddress-Signature": sign(autSecret, ts, body),
		"X-OneAddress-Dispatch":  "dispatch-" + vectorID,
	}
	return body, headers
}

func autKey(t *testing.T, v multiVectorFile, vectorID string) string {
	t.Helper()
	_, _, key, _ := findMulti(t, v, vectorID)
	return key
}

func kindsOf(body map[string]any, key string) []string {
	raw, _ := body[key].([]string)
	if raw != nil {
		return raw
	}
	// Values that came through json (the notAccepted list is []string already;
	// this covers a future change to []any).
	if anys, ok := body[key].([]any); ok {
		out := make([]string, 0, len(anys))
		for _, a := range anys {
			if s, ok := a.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func equalKinds(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestAcceptedUpdateTypes_PhoneOnlyRefusedByAddressOnlyReceiver(t *testing.T) {
	v := loadMultiVectors(t)
	calls := 0
	store := &autMemStore{seen: map[string]bool{}}
	h := NewHandler(autSecret, autKey(t, v, "session-multi-2"), func(UpdateEvent) error { calls++; return nil }).WithRequireLoa(false).
		WithIdempotencyStore(store)

	body, headers := autSigned(t, v, "session-multi-2", "contact.updated")
	status, resp := h.Handle(body, headers)

	if status != 422 {
		t.Fatalf("status = %d, want 422: %v", status, resp)
	}
	if resp["error"] != "update_type_not_accepted" {
		t.Errorf("error = %v, want update_type_not_accepted", resp["error"])
	}
	if got := kindsOf(resp, "update_types"); !equalKinds(got, []string{"phone"}) {
		t.Errorf("update_types = %v, want [phone]", got)
	}
	if got := kindsOf(resp, "accepted_update_types"); !equalKinds(got, []string{"address"}) {
		t.Errorf("accepted_update_types = %v, want [address]", got)
	}
	if calls != 0 {
		t.Errorf("onUpdate called %d times, want 0", calls)
	}
	// Left unmarked, so the retry after the declaration widens is reprocessed.
	if store.Has("dispatch-session-multi-2") {
		t.Errorf("a refused dispatch must not be marked seen")
	}
}

func TestAcceptedUpdateTypes_PhoneOnlyDeliveredToReceiverThatDeclaredPhone(t *testing.T) {
	v := loadMultiVectors(t)
	var seen []UpdateEvent
	store := &autMemStore{seen: map[string]bool{}}
	h := NewHandler(autSecret, autKey(t, v, "session-multi-2"), func(e UpdateEvent) error { seen = append(seen, e); return nil }).WithRequireLoa(false).
		WithAcceptedUpdateTypes("phone").
		WithIdempotencyStore(store)

	body, headers := autSigned(t, v, "session-multi-2", "contact.updated")
	status, resp := h.Handle(body, headers)

	if status != 200 {
		t.Fatalf("status = %d, want 200: %v", status, resp)
	}
	if len(seen) != 1 {
		t.Fatalf("onUpdate called %d times, want 1", len(seen))
	}
	e := seen[0]
	if e.Event != "contact.updated" {
		t.Errorf("Event = %q, want contact.updated", e.Event)
	}
	if !equalKinds(e.UpdateTypes, []string{"phone"}) {
		t.Errorf("UpdateTypes = %v, want [phone]", e.UpdateTypes)
	}
	if e.NewPhone != "+61412345678" {
		t.Errorf("NewPhone = %q, want canonical E.164", e.NewPhone)
	}
	if e.NewEmail != "" {
		t.Errorf("NewEmail = %q, want empty on a phone-only update", e.NewEmail)
	}
	if e.Address != (Address{}) {
		t.Errorf("Address = %+v, want zero on a phone-only update", e.Address)
	}
	if got := kindsOf(resp, "accepted_update_types"); !equalKinds(got, []string{"address", "phone"}) {
		t.Errorf("accepted_update_types = %v, want [address phone]", got)
	}
	if !store.Has("dispatch-session-multi-2") {
		t.Errorf("a delivered dispatch must be marked seen")
	}
}

func TestAcceptedUpdateTypes_AllThreeKindsRefusedByAddressOnlyReceiver(t *testing.T) {
	v := loadMultiVectors(t)
	h := NewHandler(autSecret, autKey(t, v, "session-multi-1"), func(UpdateEvent) error { return nil }).WithRequireLoa(false)

	body, headers := autSigned(t, v, "session-multi-1", "address.updated")
	status, resp := h.Handle(body, headers)

	if status != 422 {
		t.Fatalf("status = %d, want 422: %v", status, resp)
	}
	if got := kindsOf(resp, "update_types"); !equalKinds(got, []string{"phone", "email"}) {
		t.Errorf("update_types = %v, want the two undeclared kinds [phone email]", got)
	}
}

func TestAcceptedUpdateTypes_AllThreeKindsDeliveredWhenAllDeclared(t *testing.T) {
	v := loadMultiVectors(t)
	var got *UpdateEvent
	h := NewHandler(autSecret, autKey(t, v, "session-multi-1"), func(e UpdateEvent) error { got = &e; return nil }).WithRequireLoa(false).
		WithAcceptedUpdateTypes("phone", "email")

	body, headers := autSigned(t, v, "session-multi-1", "address.updated")
	status, resp := h.Handle(body, headers)

	if status != 200 {
		t.Fatalf("status = %d, want 200: %v", status, resp)
	}
	if got == nil {
		t.Fatal("onUpdate not called")
	}
	if !equalKinds(got.UpdateTypes, []string{"address", "phone", "email"}) {
		t.Errorf("UpdateTypes = %v", got.UpdateTypes)
	}
	if got.Address.Street == "" {
		t.Errorf("Address should be populated on an update that concerns address")
	}
	if got.NewPhone == "" || got.NewEmail == "" {
		t.Errorf("NewPhone/NewEmail should be populated: %q %q", got.NewPhone, got.NewEmail)
	}
}

func TestAcceptedUpdateTypes_DeclarationRidesEveryAuthenticatedAck(t *testing.T) {
	h := NewHandler(autSecret, "", func(UpdateEvent) error { return nil }).WithRequireLoa(false).WithAcceptedUpdateTypes("email")
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	body := `{"event":"something.else"}`
	status, resp := h.Handle(body, map[string]string{
		"X-OneAddress-Timestamp": ts,
		"X-OneAddress-Signature": sign(autSecret, ts, body),
	})
	if status != 200 || resp["skipped"] != true {
		t.Fatalf("unknown event should be skip-acked: %d %v", status, resp)
	}
	if got := kindsOf(resp, "accepted_update_types"); !equalKinds(got, []string{"address", "email"}) {
		t.Errorf("accepted_update_types = %v, want [address email]", got)
	}
}

func TestAcceptedUpdateTypes_WithheldFromAnUnsignedCaller(t *testing.T) {
	h := NewHandler(autSecret, "", func(UpdateEvent) error { return nil }).WithRequireLoa(false)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	status, resp := h.Handle(`{"event":"address.updated"}`, map[string]string{
		"X-OneAddress-Timestamp": ts,
		"X-OneAddress-Signature": "deadbeef",
	})
	if status != 401 {
		t.Fatalf("status = %d, want 401", status)
	}
	if _, present := resp["accepted_update_types"]; present {
		t.Errorf("a 401 must not disclose the declaration: %v", resp)
	}
}

func TestAcceptedUpdateTypes_Normalised(t *testing.T) {
	h := NewHandler(autSecret, "", func(UpdateEvent) error { return nil }).WithRequireLoa(false).
		WithAcceptedUpdateTypes("email", "bogus", "email", "phone")
	if got := h.declaredKinds(); !equalKinds(got, []string{"address", "phone", "email"}) {
		t.Errorf("declaredKinds = %v, want canonical [address phone email]", got)
	}
	h2 := NewHandler(autSecret, "", func(UpdateEvent) error { return nil }).WithRequireLoa(false).WithAcceptedUpdateTypes()
	if got := h2.declaredKinds(); !equalKinds(got, []string{"address"}) {
		t.Errorf("an empty declaration is address-only, got %v", got)
	}
}

func TestAcceptedUpdateTypes_ContactUpdatedWithoutEnvelopeIs400(t *testing.T) {
	h := NewHandler(autSecret, "", func(UpdateEvent) error { return nil }).WithRequireLoa(false).WithAcceptedUpdateTypes("phone")
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	body := `{"event":"contact.updated","partner_id":"p"}`
	status, resp := h.Handle(body, map[string]string{
		"X-OneAddress-Timestamp": ts,
		"X-OneAddress-Signature": sign(autSecret, ts, body),
	})
	if status != 400 || resp["error"] != "missing_session_envelope" {
		t.Fatalf("got %d %v, want 400 missing_session_envelope", status, resp)
	}
}
