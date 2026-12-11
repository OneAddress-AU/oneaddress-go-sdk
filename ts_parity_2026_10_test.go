package oneaddress

// TypeScript-parity refusals (24 Oct 2026), one test per audit finding:
//
//  1. LOA enforcement: requireLoa is on by default (24 Oct 2026), so a dispatch
//     with no loa_encrypted is refused on BOTH the D5 and legacy paths; an LOA
//     that fails to decrypt or verify is a refusal, never a silent drop.
//  2. A handler's error text stays in the log, never in the 500 body.
//  3. A declared kind must carry its value (validateAddress and
//     requireContactValue).
//  4. The LOA must name the same update_uid as its envelope.
//  5. WithToleranceSecs refuses <= 0 and > 86400 at construction.
//
// Mutation (24 Oct 2026), each red with its fix reverted: presence check
// removed from the D5 path, RED; from the legacy path, RED; requireLoa default
// pinned false, RED; openLoa's decrypt error ignored, RED; signature check
// removed, RED; binding check removed, RED; internalHandlerError echoing
// err.Error(), RED; address validation removed (D5), RED; (legacy), RED;
// requireContactValue removed, RED; tolerance bound removed, RED.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	gohkdf "golang.org/x/crypto/hkdf"
)

// The SPKI half of the fixed partner keypair every ecdh-* and session-*
// vector uses (packages/protocol/src/test-vectors.json, ecdh-1).
const parityPartnerSPKI = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqFmYg3ct73DoAR3WHO5pUr/bVtaKUlLb9bd+g0KwJGZkgUhGop6JhSzQZw08zuvLbvkJXZnz0BHfsXy4MfeTjg=="

// sealSession produces a {session_key_share, session_envelope} pair the
// handler can open with ecdhPrivKeyB64: ECDH-ES to the partner key, HKDF-SHA256
// under oneaddress:session-key-wrap:{partner_id}, AES-256-GCM. Mirrors
// encryptSessionForPartner in @oneaddress/crypto.
func sealSession(t *testing.T, plaintext []byte) (map[string]any, string) {
	t.Helper()
	recipient, err := loadECDHPublicKey(parityPartnerSPKI)
	if err != nil {
		t.Fatal(err)
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := eph.ECDH(recipient)
	if err != nil {
		t.Fatal(err)
	}
	gcmSeal := func(key, iv, pt []byte) []byte {
		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		g, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		return g.Seal(nil, iv, pt, nil)
	}
	random := func(n int) []byte {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	skN := random(32)
	salt := random(32)
	wrapKey := make([]byte, 32)
	if _, err := io.ReadFull(gohkdf.New(sha256.New, shared, salt, sessionWrapInfo(ecdhPartnerID)), wrapKey); err != nil {
		t.Fatal(err)
	}
	wrapIV := random(12)
	wrapped := append(append(append([]byte{}, salt...), wrapIV...), gcmSeal(wrapKey, wrapIV, skN)...)
	envIV := random(12)
	envelope := append(append([]byte{}, envIV...), gcmSeal(skN, envIV, plaintext)...)
	epk, err := x509.MarshalPKIXPublicKey(eph.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	share := map[string]any{
		"key_id":      sdShareKeyID,
		"wrapped_key": base64.RawURLEncoding.EncodeToString(wrapped),
		"epk":         base64.RawURLEncoding.EncodeToString(epk),
		"alg":         sessionAlg,
		"v":           2,
	}
	return share, base64.RawURLEncoding.EncodeToString(envelope)
}

// sessionPlaintext is an address-only envelope naming updateUID.
func sessionPlaintext(updateUID string) map[string]any {
	return map[string]any{
		"v":             2,
		"update_uid":    updateUID,
		"verified_name": "Timothy Hooper",
		"new_address": map[string]any{
			"street": "42 Wallaby Way", "suburb": "Sydney", "state": "NSW", "postcode": "2000", "country": "AU",
		},
		"account_number": "EI-4821",
	}
}

// signedLoa returns a D5 LOA for updateUID signed by a fresh key, and that
// key's SPKI.
func signedLoa(t *testing.T, updateUID string) (OneAddressD5LOA, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	loa := fixtureLoa()
	loa.UpdateUID = updateUID
	digest := sha256.Sum256([]byte(CanonicalD5LoaForm(loa)))
	loa.OneAddressSignature = signP1363(t, priv, digest[:])
	return loa, spkiB64(t, &priv.PublicKey)
}

// sealedLoa seals an LOA as a loa_encrypted block.
func sealedLoa(t *testing.T, loa OneAddressD5LOA) map[string]any {
	t.Helper()
	b, err := json.Marshal(loa)
	if err != nil {
		t.Fatal(err)
	}
	share, env := sealSession(t, b)
	return map[string]any{"session_envelope": env, "session_key_share": share}
}

// d5Body builds a signed-ready D5 address.updated body around envelope
// plaintext, with an optional loa_encrypted block.
func d5Body(t *testing.T, plaintext map[string]any, loaEncrypted map[string]any) string {
	t.Helper()
	pt, err := json.Marshal(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	share, env := sealSession(t, pt)
	body := map[string]any{
		"event":              "address.updated",
		"oneaddress_version": "2026.1",
		"partner_id":         ecdhPartnerID,
		"session_envelope":   env,
		"session_key_share":  share,
	}
	if loaEncrypted != nil {
		body["loa_encrypted"] = loaEncrypted
	}
	// The relay lists in the signed body the kinds it sealed.
	if kinds, ok := plaintext["update_types"]; ok {
		body["update_types"] = kinds
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// d5BodyWithV2Loa builds a D5 body whose LOA carries the v2 binding the relay
// has signed since 24 Oct 2026, under a fresh key. It returns the body, the
// LOA and the key's SPKI.
func d5BodyWithV2Loa(t *testing.T, plaintext map[string]any, updateUID string) (string, OneAddressD5LOA, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := json.Marshal(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	share, env := sealSession(t, pt)
	loa := fixtureLoa()
	loa.UpdateUID = updateUID
	d1 := sha256.Sum256([]byte(CanonicalD5LoaForm(loa)))
	loa.OneAddressSignature = signP1363(t, priv, d1[:])
	digest, _ := LoaEnvelopeSHA256(env)
	pid := ecdhPartnerID
	aliases := []string{}
	loa.PartnerID, loa.EnvelopeSHA256, loa.ConsumerTypedAliases = &pid, &digest, &aliases
	text, err := CanonicalD5LoaFormV2(loa)
	if err != nil {
		t.Fatal(err)
	}
	d2 := sha256.Sum256([]byte(text))
	sig := signP1363(t, priv, d2[:])
	loa.OneAddressSignatureV2 = &sig
	b, err := json.Marshal(map[string]any{
		"event":              "address.updated",
		"oneaddress_version": "2026.1",
		"partner_id":         ecdhPartnerID,
		"update_id":          updateUID,
		"session_envelope":   env,
		"session_key_share":  share,
		"loa_encrypted":      sealedLoa(t, loa),
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b), loa, spkiB64(t, &priv.PublicKey)
}

// legacyBody builds a legacy single-blob address.updated body.
func legacyBody(t *testing.T, address map[string]any, loaEncrypted map[string]any) string {
	t.Helper()
	pt, err := json.Marshal(address)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := reEncryptForRecipient(pt, parityPartnerSPKI, []byte("oneaddress:"+ecdhPartnerID))
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"event":              "address.updated",
		"oneaddress_version": "1",
		"partner_id":         ecdhPartnerID,
		"address_encrypted":  enc,
	}
	if loaEncrypted != nil {
		body["loa_encrypted"] = loaEncrypted
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func legacyAddress(updateUID string) map[string]any {
	a := map[string]any{"street": "42 Collins Street", "suburb": "Melbourne", "state": "VIC", "postcode": "3000", "country": "AU"}
	if updateUID != "" {
		a["update_uid"] = updateUID
	}
	return a
}

type parityRun struct {
	status int
	resp   map[string]any
	calls  int
	event  UpdateEvent
}

func runParity(t *testing.T, h func(onUpdate func(UpdateEvent) error) *Handler, body string) parityRun {
	t.Helper()
	var r parityRun
	handler := h(func(e UpdateEvent) error { r.calls++; r.event = e; return nil })
	body, headers := signAndHeaders(tvSecret, body, "")
	r.status, r.resp = handler.Handle(body, headers)
	return r
}

// plainHandler opts out of the LOA requirement, so a test of something else
// is not refused for a missing consent proof. defaultHandler keeps the
// default (on since 24 Oct 2026).
func plainHandler(onUpdate func(UpdateEvent) error) *Handler {
	return defaultHandler(onUpdate).WithRequireLoa(false)
}

func defaultHandler(onUpdate func(UpdateEvent) error) *Handler {
	return NewHandler(tvSecret, ecdhPrivKeyB64, onUpdate)
}

func refused(t *testing.T, r parityRun, code string) {
	t.Helper()
	if r.status != 500 || r.resp["error"] != code {
		t.Fatalf("status=%d resp=%v, want 500 %s", r.status, r.resp, code)
	}
	if r.calls != 0 {
		t.Fatalf("onUpdate ran %d times on a refused dispatch", r.calls)
	}
}

// ── 1. LOA presence and failure ──────────────────────────────────────────────

func TestLoaRequiredFollowsTheKey(t *testing.T) {
	_, pub := signedLoa(t, "u-1")
	withKey := func(onUpdate func(UpdateEvent) error) *Handler {
		return defaultHandler(onUpdate).WithLoaPublicKey(pub)
	}

	t.Run("D5 dispatch with no loa_encrypted is refused when the key is set", func(t *testing.T) {
		refused(t, runParity(t, withKey, d5Body(t, sessionPlaintext("u-1"), nil)), "loa_missing")
	})
	t.Run("legacy dispatch with no loa_encrypted is refused when the key is set", func(t *testing.T) {
		refused(t, runParity(t, withKey, legacyBody(t, legacyAddress(""), nil)), "loa_missing")
	})
	t.Run("WithRequireLoa(false) is the explicit opt-out", func(t *testing.T) {
		r := runParity(t, func(f func(UpdateEvent) error) *Handler { return withKey(f).WithRequireLoa(false) },
			d5Body(t, sessionPlaintext("u-1"), nil))
		if r.status != 200 || r.calls != 1 {
			t.Fatalf("status=%d calls=%d resp=%v, want 200 and one call", r.status, r.calls, r.resp)
		}
	})
	t.Run("WithRequireLoa(true) refuses without a key", func(t *testing.T) {
		r := runParity(t, func(f func(UpdateEvent) error) *Handler { return defaultHandler(f).WithRequireLoa(true) },
			d5Body(t, sessionPlaintext("u-1"), nil))
		refused(t, r, "loa_missing")
	})
	// 24 Oct 2026: on by default, key or no key. Mutation: loaRequired back
	// to following the key, RED.
	t.Run("no key and no opt-out is refused", func(t *testing.T) {
		refused(t, runParity(t, defaultHandler, d5Body(t, sessionPlaintext("u-1"), nil)), "loa_missing")
	})
	t.Run("WithRequireLoa(false) with no key keeps processing", func(t *testing.T) {
		r := runParity(t, plainHandler, d5Body(t, sessionPlaintext("u-1"), nil))
		if r.status != 200 || r.calls != 1 {
			t.Fatalf("status=%d calls=%d, want 200 and one call", r.status, r.calls)
		}
	})
}

func TestLoaVerifiedUnderTheKey(t *testing.T) {
	loa, _ := signedLoa(t, "u-1")
	_, otherPub := signedLoa(t, "u-1")

	t.Run("a valid, bound LOA is accepted and exposed", func(t *testing.T) {
		body, v2, v2Pub := d5BodyWithV2Loa(t, sessionPlaintext("u-1"), "u-1")
		r := runParity(t, func(f func(UpdateEvent) error) *Handler { return defaultHandler(f).WithLoaPublicKey(v2Pub) }, body)
		if r.status != 200 || r.calls != 1 {
			t.Fatalf("status=%d resp=%v, want 200", r.status, r.resp)
		}
		if r.event.D5LOA == nil || r.event.LoaRef != D5LoaRef(v2) {
			t.Fatalf("D5LOA=%v LoaRef=%q, want the decrypted LOA and its ref", r.event.D5LOA, r.event.LoaRef)
		}
	})
	t.Run("an LOA signed by another key is refused on the D5 path", func(t *testing.T) {
		r := runParity(t, func(f func(UpdateEvent) error) *Handler { return defaultHandler(f).WithLoaPublicKey(otherPub) },
			d5Body(t, sessionPlaintext("u-1"), sealedLoa(t, loa)))
		refused(t, r, "loa_signature_invalid")
	})
	t.Run("an LOA signed by another key is refused on the legacy path", func(t *testing.T) {
		r := runParity(t, func(f func(UpdateEvent) error) *Handler { return defaultHandler(f).WithLoaPublicKey(otherPub) },
			legacyBody(t, legacyAddress(""), sealedLoa(t, loa)))
		refused(t, r, "loa_signature_invalid")
	})
}

func TestLoaThatFailsToDecryptIsRefused(t *testing.T) {
	loa, _ := signedLoa(t, "u-1")
	broken := sealedLoa(t, loa)
	broken["session_envelope"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	// No key configured: the old behaviour dropped the LOA and applied the
	// update, so a consent proof that could not be read was simply ignored.
	t.Run("D5 path", func(t *testing.T) {
		refused(t, runParity(t, plainHandler, d5Body(t, sessionPlaintext("u-1"), broken)), "loa_decrypt_failed")
	})
	t.Run("legacy path", func(t *testing.T) {
		refused(t, runParity(t, plainHandler, legacyBody(t, legacyAddress(""), broken)), "loa_decrypt_failed")
	})
}

// ── 4. LOA bound to the envelope ─────────────────────────────────────────────

func TestLoaBoundToEnvelope(t *testing.T) {
	loa, pub := signedLoa(t, "u-other")
	withKey := func(f func(UpdateEvent) error) *Handler { return defaultHandler(f).WithLoaPublicKey(pub) }

	t.Run("a genuine LOA for a different update is refused (D5)", func(t *testing.T) {
		refused(t, runParity(t, withKey, d5Body(t, sessionPlaintext("u-1"), sealedLoa(t, loa))), "loa_update_mismatch")
	})
	t.Run("a genuine LOA for a different update is refused (legacy)", func(t *testing.T) {
		refused(t, runParity(t, withKey, legacyBody(t, legacyAddress("u-1"), sealedLoa(t, loa))), "loa_update_mismatch")
	})
	t.Run("refused without a key too", func(t *testing.T) {
		refused(t, runParity(t, plainHandler, d5Body(t, sessionPlaintext("u-1"), sealedLoa(t, loa))), "loa_update_mismatch")
	})
	t.Run("an envelope with no update_uid is let through", func(t *testing.T) {
		body, _, v2Pub := d5BodyWithV2Loa(t, sessionPlaintext(""), "u-other")
		r := runParity(t, func(f func(UpdateEvent) error) *Handler { return defaultHandler(f).WithLoaPublicKey(v2Pub) }, body)
		if r.status != 200 || r.calls != 1 {
			t.Fatalf("status=%d resp=%v, want 200", r.status, r.resp)
		}
	})
}

// ── 2. Handler error text stays local ───────────────────────────────────────

func TestHandlerErrorTextNotEchoed(t *testing.T) {
	const secret = "pq: password authentication failed for user partner_admin"
	fail := func(UpdateEvent) error { return errors.New(secret) }
	check := func(t *testing.T, status int, resp map[string]any) {
		t.Helper()
		if status != 500 {
			t.Fatalf("status = %d, want 500", status)
		}
		b, _ := json.Marshal(resp)
		if strings.Contains(string(b), "partner_admin") {
			t.Fatalf("500 body echoes the handler's error: %s", b)
		}
		if resp["error"] != "Internal handler error" {
			t.Fatalf("error = %v, want Internal handler error", resp["error"])
		}
	}

	t.Run("onUpdate on the D5 path", func(t *testing.T) {
		body := d5Body(t, sessionPlaintext("u-1"), nil)
		body, headers := signAndHeaders(tvSecret, body, "")
		status, resp := plainHandler(fail).Handle(body, headers)
		check(t, status, resp)
	})
	t.Run("onUpdate on the legacy path", func(t *testing.T) {
		body := legacyBody(t, legacyAddress(""), nil)
		body, headers := signAndHeaders(tvSecret, body, "")
		status, resp := plainHandler(fail).Handle(body, headers)
		check(t, status, resp)
	})
	t.Run("onVerify", func(t *testing.T) {
		var m map[string]any
		_ = json.Unmarshal([]byte(legacyBody(t, legacyAddress(""), nil)), &m)
		m["event"] = "address.verify"
		b, _ := json.Marshal(m)
		h := plainHandler(nil).WithVerify(func(UpdateEvent) (map[string]any, error) { return nil, errors.New(secret) })
		_, headers := signAndHeaders(tvSecret, string(b), "")
		status, resp := h.Handle(string(b), headers)
		check(t, status, resp)
	})
	t.Run("onAccountVerify", func(t *testing.T) {
		body := `{"event":"account.verify","partner_id":"` + ecdhPartnerID + `","customer":{"name":"Tim"}}`
		h := plainHandler(nil).WithAccountVerify(func(AccountVerifyEvent) (map[string]any, error) { return nil, errors.New(secret) })
		body, headers := signAndHeaders(tvSecret, body, "")
		status, resp := h.Handle(body, headers)
		check(t, status, resp)
	})
	t.Run("onTest", func(t *testing.T) {
		body := testEventBody(t, "address.test", sdEnvelope)
		h := plainHandler(nil).WithTest(func(TestEvent) error { return errors.New(secret) })
		body, headers := signAndHeaders(tvSecret, body, "")
		status, resp := h.Handle(body, headers)
		check(t, status, resp)
	})
}

// ── 3. Declared kinds must carry their value ────────────────────────────────

func TestDeclaredKindsValidated(t *testing.T) {
	all := func(f func(UpdateEvent) error) *Handler {
		return plainHandler(f).WithAcceptedUpdateTypes("address", "phone", "email")
	}

	t.Run("a declared address missing a field is refused", func(t *testing.T) {
		pt := sessionPlaintext("u-1")
		pt["new_address"].(map[string]any)["postcode"] = ""
		refused(t, runParity(t, all, d5Body(t, pt, nil)), "invalid_decrypted_payload")
	})
	t.Run("a declared address that is absent is refused", func(t *testing.T) {
		pt := sessionPlaintext("u-1")
		delete(pt, "new_address")
		pt["update_types"] = []string{"address"}
		refused(t, runParity(t, all, d5Body(t, pt, nil)), "invalid_decrypted_payload")
	})
	t.Run("a declared phone with no new_phone is refused", func(t *testing.T) {
		pt := sessionPlaintext("u-1")
		delete(pt, "new_address")
		pt["update_types"] = []string{"phone"}
		refused(t, runParity(t, all, d5Body(t, pt, nil)), "invalid_decrypted_payload")
	})
	t.Run("a declared email with no new_email is refused", func(t *testing.T) {
		pt := sessionPlaintext("u-1")
		delete(pt, "new_address")
		pt["update_types"] = []string{"email"}
		pt["new_phone"] = "+61412345678"
		refused(t, runParity(t, all, d5Body(t, pt, nil)), "invalid_decrypted_payload")
	})
	t.Run("a contact-only update with its value is delivered", func(t *testing.T) {
		pt := sessionPlaintext("u-1")
		delete(pt, "new_address")
		pt["update_types"] = []string{"phone"}
		pt["new_phone"] = "+61412345678"
		r := runParity(t, all, d5Body(t, pt, nil))
		if r.status != 200 || r.event.NewPhone != "+61412345678" {
			t.Fatalf("status=%d resp=%v phone=%q, want 200 with the phone", r.status, r.resp, r.event.NewPhone)
		}
	})
	t.Run("a legacy address missing a field is refused", func(t *testing.T) {
		a := legacyAddress("")
		delete(a, "suburb")
		refused(t, runParity(t, plainHandler, legacyBody(t, a, nil)), "invalid_decrypted_payload")
	})
}

// ── 5. Tolerance bounded at construction ────────────────────────────────────

func TestToleranceBounded(t *testing.T) {
	for _, secs := range []int{0, -1, MaxToleranceSecs + 1} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("WithToleranceSecs(%d) did not panic", secs)
				}
			}()
			plainHandler(nil).WithToleranceSecs(secs)
		}()
	}
	for _, secs := range []int{1, 300, MaxToleranceSecs} {
		if h := plainHandler(nil).WithToleranceSecs(secs); h.toleranceSecs != secs {
			t.Errorf("WithToleranceSecs(%d) stored %d", secs, h.toleranceSecs)
		}
	}
}
