package oneaddress

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"
)

// effective_date: the move date a scheduled move carries, so a recipient sent
// an update days early applies it from that date rather than from receipt.
// Mirrors the TypeScript SDK's effective-date.test.ts.

func edSigned(t *testing.T, v multiVectorFile, extra map[string]any) (string, map[string]string) {
	t.Helper()
	body, headers := autSigned(t, v, "session-multi-1", "address.updated")
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	for k, val := range extra {
		m[k] = val
	}
	raw, _ := json.Marshal(m)
	headers["X-OneAddress-Signature"] = sign(autSecret, headers["X-OneAddress-Timestamp"], string(raw))
	return string(raw), headers
}

func edHandler(t *testing.T, v multiVectorFile, got **UpdateEvent, store IdempotencyStore) *Handler {
	h := NewHandler(autSecret, autKey(t, v, "session-multi-1"), func(e UpdateEvent) error { *got = &e; return nil }).
		WithRequireLoa(false).WithAcceptedUpdateTypes("phone", "email")
	if store != nil {
		h = h.WithIdempotencyStore(store)
	}
	return h
}

type edVectorFile struct {
	Groups []struct {
		ID                  string          `json:"id"`
		PartnerID           string          `json:"partner_id"`
		PartnerPrivKeyPKCS8 string          `json:"partner_private_key_pkcs8_b64"`
		SessionKeyShare     SessionKeyShare `json:"session_key_share"`
		SessionEnvelope     string          `json:"session_envelope"`
		Cases               []struct {
			BodyEffectiveDate *string `json:"body_effective_date"`
			Expect            string  `json:"expect"`
			Why               string  `json:"why"`
		} `json:"cases"`
	} `json:"session_effective_date"`
}

// The shared vectors: packages/protocol/src/test-vectors.json, session_effective_date.
func TestEffectiveDate_SharedVectors(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatal(err)
	}
	var v edVectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Groups) == 0 {
		t.Fatal("no session_effective_date vectors")
	}
	for _, g := range v.Groups {
		for _, c := range g.Cases {
			now := time.Now()
			ts := strconv.FormatInt(now.Unix(), 10)
			body := map[string]any{
				"event": "address.updated", "oneaddress_version": "2026.1", "update_id": 48213,
				"partner_id": g.PartnerID, "user_id": "test:consumer",
				"timestamp":        now.UTC().Format(time.RFC3339Nano),
				"session_envelope": g.SessionEnvelope, "session_key_share": g.SessionKeyShare,
				"key_share_expiry": now.UTC().AddDate(0, 0, 90).Format(time.RFC3339Nano),
				"id_verification": map[string]any{
					"method": "identity_document", "verified_at": now.UTC().Format(time.RFC3339Nano),
					"verified": true, "platform": "oneaddress/v1",
				},
			}
			if c.BodyEffectiveDate != nil {
				body["effective_date"] = *c.BodyEffectiveDate
			}
			rawBody, _ := json.Marshal(body)
			headers := map[string]string{
				"X-OneAddress-Timestamp": ts,
				"X-OneAddress-Signature": sign(autSecret, ts, string(rawBody)),
			}
			var got *UpdateEvent
			h := NewHandler(autSecret, g.PartnerPrivKeyPKCS8, func(e UpdateEvent) error { got = &e; return nil }).WithRequireLoa(false)
			status, resp := h.Handle(string(rawBody), headers)
			want := ""
			if c.BodyEffectiveDate != nil {
				want = *c.BodyEffectiveDate
			}
			switch c.Expect {
			case "accept":
				if status != 200 || got == nil || got.EffectiveDate != want {
					t.Errorf("%s / %s: status %d, resp %v, event %+v", g.ID, c.Why, status, resp, got)
				}
			default:
				if status != 500 || got != nil {
					t.Errorf("%s / %s: status %d, want 500 and no onUpdate", g.ID, c.Why, status)
				}
			}
		}
	}
}

func TestEffectiveDate_EmptyOnAnImmediateUpdate(t *testing.T) {
	v := loadMultiVectors(t)
	var got *UpdateEvent
	body, headers := edSigned(t, v, nil)
	if status, resp := edHandler(t, v, &got, nil).Handle(body, headers); status != 200 {
		t.Fatalf("status = %d: %v", status, resp)
	}
	if got.EffectiveDate != "" {
		t.Errorf("EffectiveDate = %q, want empty", got.EffectiveDate)
	}
}

func TestEffectiveDate_MalformedRefusedBeforeOnUpdate(t *testing.T) {
	v := loadMultiVectors(t)
	for _, bad := range []any{"2026-12-07T00:00:00Z", "2026-02-30", "07/12/2026", 20261207, nil} {
		var got *UpdateEvent
		store := &autMemStore{seen: map[string]bool{}}
		body, headers := edSigned(t, v, map[string]any{"effective_date": bad})
		status, resp := edHandler(t, v, &got, store).Handle(body, headers)
		if status != 400 || resp["error"] != "invalid_effective_date" {
			t.Errorf("%v: status = %d, resp = %v", bad, status, resp)
		}
		if got != nil {
			t.Errorf("%v: onUpdate ran", bad)
		}
		if store.seen[headers["X-OneAddress-Dispatch"]] {
			t.Errorf("%v: dispatch marked seen", bad)
		}
	}
}
