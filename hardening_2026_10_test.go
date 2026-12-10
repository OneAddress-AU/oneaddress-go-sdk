package oneaddress

// Two hardening fixes (23 Oct 2026): the dispatch id comes from the SIGNED
// body when present and a disagreeing header is refused; an empty webhook
// secret verifies nothing.
//
// Mutation (23 Oct 2026): mismatch check removed, RED; header used alone,
// RED; empty-secret check removed from VerifySignature, RED; from Handle, RED.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestDispatchIDFromSignedBody(t *testing.T) {
	t.Run("a header disagreeing with the signed body is refused", func(t *testing.T) {
		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).WithRequireLoa(false)
		body := `{"event":"address.updated","oneaddress_version":"2026.1","dispatch_id":"real-1"}`
		body, headers := signAndHeaders(tvSecret, body, "forged-2")
		status, resp := h.Handle(body, headers)
		if status != 400 || resp["error"] != "dispatch_id_mismatch" {
			t.Fatalf("status=%d resp=%v, want 400 dispatch_id_mismatch", status, resp)
		}
	})

	t.Run("the signed body id is the idempotency key, with no header at all", func(t *testing.T) {
		store := &memStore{seen: map[string]bool{"real-1": true}}
		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).WithRequireLoa(false).WithIdempotencyStore(store)
		body := `{"event":"address.updated","oneaddress_version":"2026.1","dispatch_id":"real-1"}`
		body, headers := signAndHeaders(tvSecret, body, "")
		delete(headers, "X-OneAddress-Dispatch")
		status, resp := h.Handle(body, headers)
		if status != 200 || resp["duplicate"] != true {
			t.Fatalf("status=%d resp=%v, want 200 duplicate", status, resp)
		}
	})
}

func TestEmptySecretVerifiesNothing(t *testing.T) {
	mac := hmac.New(sha256.New, []byte(""))
	mac.Write([]byte("1.{}"))
	if VerifySignature("{}", hex.EncodeToString(mac.Sum(nil)), "1", "") {
		t.Fatal("VerifySignature accepted a signature under an empty secret")
	}

	h := NewHandler("", ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).WithRequireLoa(false)
	body := `{"event":"address.updated"}`
	body, headers := signAndHeaders("", body, "d-1")
	if status, _ := h.Handle(body, headers); status != 500 {
		t.Fatalf("status=%d, want 500 for a handler with no secret", status)
	}
}
