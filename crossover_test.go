package oneaddress

// Key-crossover scoped skip (Option A dual-wrap) — the Go SDK receiver half.
//
// The handler holds ONE key (WithKeyID). A D5 copy sealed to a DIFFERENT key_id
// whose crossover_key_ids names our key is skip-acked — a copy sealed to our key
// is guaranteed to arrive too. Everything else decrypts as normal and errors
// loudly on a wrong key, so a genuine misconfiguration is never swallowed. See
// docs/architecture/key-crossover-dual-wrap.md.

import (
	"encoding/json"
	"testing"
)

const (
	xoOldKey   = "key-old-2222"
	xoThirdKey = "key-third-3333"
)

// crossoverBody builds a D5 address.updated body whose share carries shareKeyID.
// When realShare is true it uses the canonical fixture share (decryptable);
// otherwise a placeholder that will fail to decrypt. crossover, when non-nil, is
// attached as crossover_key_ids.
func crossoverBody(t *testing.T, shareKeyID string, crossover []string, realShare bool) string {
	t.Helper()
	share := map[string]any{
		"key_id":      shareKeyID,
		"wrapped_key": sdWrappedKey,
		"epk":         sdEPK,
		"alg":         "ECDH-ES+HKDF-SHA256+A256GCM",
		"v":           2,
	}
	envelope := sdEnvelope
	if !realShare {
		share["wrapped_key"] = "not-a-real-wrap"
		envelope = "not-a-real-envelope"
	}
	body := map[string]any{
		"event":              "address.updated",
		"oneaddress_version": "2026.1",
		"partner_id":         ecdhPartnerID,
		"id":                 "evt_xo_1",
		"session_envelope":   envelope,
		"session_key_share":  share,
	}
	if crossover != nil {
		body["crossover_key_ids"] = crossover
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal crossover body: %v", err)
	}
	return string(b)
}

func TestCrossoverSkip(t *testing.T) {
	t.Run("skip-acks a named sibling copy", func(t *testing.T) {
		called := false
		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error {
			called = true
			return nil
		}).WithRequireLoa(false).WithKeyID(sdShareKeyID)

		body := crossoverBody(t, xoOldKey, []string{xoOldKey, sdShareKeyID}, false)
		body, headers := signAndHeaders(tvSecret, body, "xo-skip-1")
		status, resp := h.Handle(body, headers)

		if status != 200 || resp["skipped"] != true || resp["crossover"] != true {
			t.Fatalf("status=%d resp=%v, want 200 {skipped,crossover}", status, resp)
		}
		if called {
			t.Error("onUpdate was invoked for a skipped sibling copy")
		}
	})

	t.Run("skip runs before the idempotency guard, claiming nothing", func(t *testing.T) {
		store := &memStore{seen: map[string]bool{}}
		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).WithRequireLoa(false).
			WithKeyID(sdShareKeyID).
			WithIdempotencyStore(store)

		body := crossoverBody(t, xoOldKey, []string{xoOldKey, sdShareKeyID}, false)
		body, headers := signAndHeaders(tvSecret, body, "xo-skip-2")
		status, resp := h.Handle(body, headers)

		if status != 200 || resp["skipped"] != true {
			t.Fatalf("status=%d resp=%v, want 200 skipped", status, resp)
		}
		if len(store.seen) != 0 {
			t.Errorf("idempotency store was touched for a skipped copy: %v", store.seen)
		}
	})

	t.Run("does not skip our own copy — it is decrypted", func(t *testing.T) {
		called := false
		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error {
			called = true
			return nil
		}).WithRequireLoa(false).WithKeyID(sdShareKeyID)

		// Sealed to OUR key, crossover names us — the copy we process.
		body := crossoverBody(t, sdShareKeyID, []string{xoOldKey, sdShareKeyID}, true)
		body, headers := signAndHeaders(tvSecret, body, "xo-own-1")
		status, resp := h.Handle(body, headers)

		if status != 200 {
			t.Fatalf("status=%d resp=%v, want 200", status, resp)
		}
		if resp["skipped"] == true {
			t.Error("own copy was skipped; it must be decrypted")
		}
		if !called {
			t.Error("onUpdate was not invoked for our own copy")
		}
	})

	t.Run("lone unknown-key dispatch still errors", func(t *testing.T) {
		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).WithRequireLoa(false).
			WithKeyID(sdShareKeyID)

		body := crossoverBody(t, xoOldKey, nil, false)
		body, headers := signAndHeaders(tvSecret, body, "xo-lone-1")
		status, resp := h.Handle(body, headers)

		if status != 500 {
			t.Fatalf("status=%d, want 500 (a genuine misconfiguration must error)", status)
		}
		if resp["skipped"] == true {
			t.Error("a lone unknown-key dispatch was skipped; it must error loudly")
		}
	})

	t.Run("crossover that does not name us still errors", func(t *testing.T) {
		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).WithRequireLoa(false).
			WithKeyID(sdShareKeyID)

		body := crossoverBody(t, xoOldKey, []string{xoOldKey, xoThirdKey}, false)
		body, headers := signAndHeaders(tvSecret, body, "xo-noname-1")
		status, resp := h.Handle(body, headers)

		if status != 500 {
			t.Fatalf("status=%d, want 500 (no copy for our key is coming)", status)
		}
		if resp["skipped"] == true {
			t.Error("a crossover that does not name us was skipped")
		}
	})

	t.Run("unconfigured keyID is unchanged behaviour", func(t *testing.T) {
		h := NewHandler(tvSecret, ecdhPrivKeyB64, func(UpdateEvent) error { return nil }).WithRequireLoa(false)
		// no WithKeyID

		body := crossoverBody(t, xoOldKey, []string{xoOldKey, sdShareKeyID}, false)
		body, headers := signAndHeaders(tvSecret, body, "xo-unset-1")
		status, resp := h.Handle(body, headers)

		if status != 500 {
			t.Fatalf("status=%d, want 500 (no keyID → falls through to decrypt)", status)
		}
		if resp["skipped"] == true {
			t.Error("unconfigured keyID skipped a copy; behaviour must be unchanged")
		}
	})
}
