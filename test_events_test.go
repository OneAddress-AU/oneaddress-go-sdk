package oneaddress

// address.test / address.test-dispatch (connection verification and the admin
// stress test). OneAddress's connection check counts a probe as decrypted ONLY
// when the reply carries verification: true, so these pin that the handler
// decrypts the D5 envelope, hands the fabricated record to WithTest (never
// onUpdate) and answers {ok, test, verification, index} only after a
// successful decrypt. Mirrors the TypeScript SDK. Uses the canonical
// session-d5-1 vector (sdEnvelope + sessionVectorShare).

import (
	"encoding/json"
	"testing"
)

// testEventBody builds a test record. The untampered envelope is resealed with
// test_verification_id, as the portal seals it, so the record answers its own
// test; a tampered one is sent as given.
func testEventBody(t *testing.T, event, envelope string) string {
	t.Helper()
	var share any = sessionVectorShare()
	if envelope == sdEnvelope {
		pt := sessionPlaintext("")
		pt["test_verification_id"] = "ver-123"
		share, envelope = sealSession(t, mustJSON(t, pt))
	}
	b, err := json.Marshal(map[string]any{
		"event":              event,
		"oneaddress_version": "2026.1",
		"partner_id":         ecdhPartnerID,
		"session_envelope":   envelope,
		"session_key_share":  share,
		"index":              3,
		"total":              5,
		"verification_id":    "ver-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type testRecorder struct {
	tests   []TestEvent
	updates int
}

func (r *testRecorder) handler(key string, withTest bool) *Handler {
	h := NewHandler(tvSecret, key, func(UpdateEvent) error { r.updates++; return nil }).WithRequireLoa(false)
	if withTest {
		h.WithTest(func(e TestEvent) error { r.tests = append(r.tests, e); return nil })
	}
	return h
}

func TestHandleTestEvents(t *testing.T) {
	for _, event := range []string{"address.test", "address.test-dispatch"} {
		t.Run(event+" decrypts and replies verification", func(t *testing.T) {
			r := &testRecorder{}
			body := testEventBody(t, event, sdEnvelope)
			body, headers := signAndHeaders(tvSecret, body, "probe-"+event)
			status, resp := r.handler(ecdhPrivKeyB64, true).Handle(body, headers)
			if status != 200 {
				t.Fatalf("status = %d (%v), want 200", status, resp)
			}
			if resp["ok"] != true || resp["test"] != true || resp["verification"] != true {
				t.Errorf("resp = %v, want ok/test/verification true", resp)
			}
			if resp["index"] != 3 {
				t.Errorf("index = %v, want 3", resp["index"])
			}
			if r.updates != 0 {
				t.Errorf("onUpdate called %d times, want 0", r.updates)
			}
			if len(r.tests) != 1 {
				t.Fatalf("onTest called %d times, want 1", len(r.tests))
			}
			e := r.tests[0]
			if e.Event != event || e.Index != 3 || e.Total != 5 || e.VerificationID != "ver-123" {
				t.Errorf("event metadata = %+v", e)
			}
			if e.Address.Street != "42 Wallaby Way" || e.Customer.Name != "Timothy Hooper" {
				t.Errorf("decrypted content = %+v / %+v", e.Address, e.Customer)
			}
		})
	}

	t.Run("KMS delegate path", func(t *testing.T) {
		r := &testRecorder{}
		ops := &ecdhDelegate{pkcs8B64: ecdhPrivKeyB64}
		body := testEventBody(t, "address.test", sdEnvelope)
		body, headers := signAndHeaders(tvSecret, body, "probe-kms")
		status, resp := r.handler("", true).WithPrivateKeyOperations(ops).Handle(body, headers)
		if status != 200 || resp["verification"] != true {
			t.Fatalf("status=%d resp=%v, want 200 verification", status, resp)
		}
		if ops.calls != 1 || len(r.tests) != 1 || r.tests[0].Address.Street != "42 Wallaby Way" {
			t.Errorf("delegate calls=%d tests=%v", ops.calls, r.tests)
		}
	})

	t.Run("tampered envelope never replies verification", func(t *testing.T) {
		r := &testRecorder{}
		tampered := sdEnvelope[:len(sdEnvelope)-4] + "AAAA"
		body := testEventBody(t, "address.test", tampered)
		body, headers := signAndHeaders(tvSecret, body, "probe-tampered")
		status, resp := r.handler(ecdhPrivKeyB64, true).Handle(body, headers)
		if status != 500 {
			t.Errorf("status = %d, want 500", status)
		}
		if _, ok := resp["verification"]; ok {
			t.Errorf("resp carries verification on a failed decrypt: %v", resp)
		}
		if len(r.tests) != 0 || r.updates != 0 {
			t.Errorf("callbacks ran on a failed decrypt: tests=%d updates=%d", len(r.tests), r.updates)
		}
	})

	t.Run("bad signature rejected before decrypt", func(t *testing.T) {
		r := &testRecorder{}
		body := testEventBody(t, "address.test", sdEnvelope)
		body, headers := signAndHeaders("whsec_wrong", body, "probe-badsig")
		status, _ := r.handler(ecdhPrivKeyB64, true).Handle(body, headers)
		if status != 401 || len(r.tests) != 0 {
			t.Errorf("status=%d tests=%d, want 401 and no callback", status, len(r.tests))
		}
	})

	t.Run("without WithTest falls through to skipped", func(t *testing.T) {
		r := &testRecorder{}
		body := testEventBody(t, "address.test", sdEnvelope)
		body, headers := signAndHeaders(tvSecret, body, "probe-unwired")
		status, resp := r.handler(ecdhPrivKeyB64, false).Handle(body, headers)
		if status != 200 || resp["skipped"] != true {
			t.Errorf("status=%d resp=%v, want 200 skipped", status, resp)
		}
		if _, ok := resp["verification"]; ok || r.updates != 0 {
			t.Errorf("unwired test record replied verification or reached onUpdate: %v", resp)
		}
	})
}
