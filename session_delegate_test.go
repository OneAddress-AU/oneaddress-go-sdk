package oneaddress

// PrivateKeyOperations (KMS/HSM delegate) tests, against the canonical
// session_d5, session_rsa and session_pq vectors. Each delegate holds the
// private key ONLY inside itself and performs the one private-key step, the
// way a KMS would; everything after it runs in the SDK.

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/cloudflare/circl/kem/xwing"
)

type delegateVector struct {
	PartnerID string          `json:"partner_id"`
	PKCS8B64  string          `json:"partner_private_key_pkcs8_b64"`
	SeedB64   string          `json:"partner_private_key_xwing_seed_b64"`
	Share     SessionKeyShare `json:"session_key_share"`
	Envelope  string          `json:"session_envelope"`
	Expected  json.RawMessage `json:"expected_session_data"`
}

func loadDelegateVectors(t *testing.T) (d5, rsaV, pq delegateVector) {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var doc struct {
		D5  []delegateVector `json:"session_d5"`
		RSA []delegateVector `json:"session_rsa"`
		PQ  []delegateVector `json:"session_pq"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(doc.D5) == 0 || len(doc.RSA) == 0 || len(doc.PQ) == 0 {
		t.Fatal("missing session_d5 / session_rsa / session_pq vectors")
	}
	return doc.D5[0], doc.RSA[0], doc.PQ[0]
}

// ecdhDelegate performs P-256 ECDH with a key only it holds.
type ecdhDelegate struct {
	pkcs8B64 string
	calls    int
}

func (d *ecdhDelegate) Name() string { return "test-ecdh" }
func (d *ecdhDelegate) DeriveSharedSecret(epkSPKI []byte) ([]byte, error) {
	d.calls++
	priv, err := loadECDHPrivateKey(d.pkcs8B64)
	if err != nil {
		return nil, err
	}
	pubAny, err := x509.ParsePKIXPublicKey(epkSPKI)
	if err != nil {
		return nil, err
	}
	pub, err := pubAny.(*ecdsa.PublicKey).ECDH()
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub)
}

// rsaDelegate performs RSA-OAEP-SHA256 with a key only it holds.
type rsaDelegate struct {
	pkcs8B64 string
	calls    int
}

func (d *rsaDelegate) Name() string { return "test-rsa" }
func (d *rsaDelegate) DecryptRSAOAEP(wrapped []byte) ([]byte, error) {
	d.calls++
	k, err := parsePKCS8PrivateKey(d.pkcs8B64)
	if err != nil {
		return nil, err
	}
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, k.(*rsa.PrivateKey), wrapped, nil)
}

// xwingDelegate performs X-Wing decapsulation with a seed only it holds.
type xwingDelegate struct {
	seedB64 string
	calls   int
}

func (d *xwingDelegate) Name() string { return "test-xwing" }
func (d *xwingDelegate) DecapsulateXWing(ct []byte) ([]byte, error) {
	d.calls++
	seed, err := decodeB64(d.seedB64)
	if err != nil {
		return nil, err
	}
	return xwing.Decapsulate(ct, seed), nil
}

// fixedSecretDelegate returns a fixed-length secret from every operation.
type fixedSecretDelegate struct {
	n     int
	calls int
}

func (d *fixedSecretDelegate) Name() string { return "test-fixed" }
func (d *fixedSecretDelegate) DeriveSharedSecret([]byte) ([]byte, error) {
	d.calls++
	return make([]byte, d.n), nil
}
func (d *fixedSecretDelegate) DecapsulateXWing([]byte) ([]byte, error) {
	d.calls++
	return make([]byte, d.n), nil
}

// nameOnly offers no operation at all.
type nameOnly struct{}

func (nameOnly) Name() string { return "test-empty" }

// assertExactly checks the decrypted plaintext equals expected_session_data
// exactly (as JSON values, so key order is irrelevant but every field counts),
// and that the typed result equals the expected decoded into SessionData.
func assertExactly(t *testing.T, v delegateVector, ops PrivateKeyOperations) {
	t.Helper()
	plain, err := decryptSessionCore(v.Share, v.Envelope, "", ops, v.PartnerID)
	if err != nil {
		t.Fatalf("decryptSessionCore via delegate: %v", err)
	}
	var gotAny, wantAny any
	if err := json.Unmarshal(plain, &gotAny); err != nil {
		t.Fatalf("plaintext is not JSON: %v", err)
	}
	if err := json.Unmarshal(v.Expected, &wantAny); err != nil {
		t.Fatalf("expected is not JSON: %v", err)
	}
	if !reflect.DeepEqual(gotAny, wantAny) {
		t.Errorf("plaintext = %s\nwant %s", plain, v.Expected)
	}

	got, err := DecryptSessionWith(v.Share, v.Envelope, ops, v.PartnerID)
	if err != nil {
		t.Fatalf("DecryptSessionWith: %v", err)
	}
	var want SessionData
	if err := json.Unmarshal(v.Expected, &want); err != nil {
		t.Fatalf("decode expected: %v", err)
	}
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("DecryptSessionWith = %+v\nwant %+v", *got, want)
	}
}

func TestDecryptSessionWithECDHDelegate(t *testing.T) {
	d5, _, _ := loadDelegateVectors(t)
	d := &ecdhDelegate{pkcs8B64: d5.PKCS8B64}
	assertExactly(t, d5, d)
	if d.calls != 2 { // once per decrypt in assertExactly
		t.Errorf("DeriveSharedSecret called %d times, want 2 (once per decrypt)", d.calls)
	}

	// Once per decrypt, checked on its own.
	d.calls = 0
	if _, err := DecryptSessionWith(d5.Share, d5.Envelope, d, d5.PartnerID); err != nil {
		t.Fatal(err)
	}
	if d.calls != 1 {
		t.Errorf("DeriveSharedSecret called %d times, want 1", d.calls)
	}
}

func TestDecryptSessionWithRSADelegate(t *testing.T) {
	_, rv, _ := loadDelegateVectors(t)
	d := &rsaDelegate{pkcs8B64: rv.PKCS8B64}
	assertExactly(t, rv, d)
	d.calls = 0
	if _, err := DecryptSessionWith(rv.Share, rv.Envelope, d, rv.PartnerID); err != nil {
		t.Fatal(err)
	}
	if d.calls != 1 {
		t.Errorf("DecryptRSAOAEP called %d times, want 1", d.calls)
	}
}

func TestDecryptSessionWithXWingDelegate(t *testing.T) {
	_, _, pq := loadDelegateVectors(t)
	d := &xwingDelegate{seedB64: pq.SeedB64}
	assertExactly(t, pq, d)
	d.calls = 0
	if _, err := DecryptSessionWith(pq.Share, pq.Envelope, d, pq.PartnerID); err != nil {
		t.Fatal(err)
	}
	if d.calls != 1 {
		t.Errorf("DecapsulateXWing called %d times, want 1", d.calls)
	}
}

func TestDelegateMissingOperationRefusedByName(t *testing.T) {
	d5, rv, pq := loadDelegateVectors(t)

	// An ECDH-only source asked for RSA and X-Wing: refused, never called.
	ecdhOnly := &ecdhDelegate{pkcs8B64: d5.PKCS8B64}
	cases := []struct {
		v    delegateVector
		op   string
		ops  PrivateKeyOperations
		name string
	}{
		{rv, "DecryptRSAOAEP", ecdhOnly, "test-ecdh"},
		{pq, "DecapsulateXWing", ecdhOnly, "test-ecdh"},
		{d5, "DeriveSharedSecret", &rsaDelegate{pkcs8B64: rv.PKCS8B64}, "test-rsa"},
		{d5, "DeriveSharedSecret", nameOnly{}, "test-empty"},
	}
	for _, c := range cases {
		_, err := DecryptSessionWith(c.v.Share, c.v.Envelope, c.ops, c.v.PartnerID)
		if err == nil {
			t.Fatalf("%s: expected refusal", c.op)
		}
		want := `key source "` + c.name + `" cannot do ` + c.op + `, which ` + c.v.Share.Alg + ` requires.`
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err, want)
		}
	}
	if ecdhOnly.calls != 0 {
		t.Errorf("refused delegate was called %d times, want 0", ecdhOnly.calls)
	}

	// The LOA path refuses the same way.
	le := LoaEncrypted{SessionEnvelope: rv.Envelope, SessionKeyShare: rv.Share}
	if _, err := DecryptLoaEncryptedWith(le, ecdhOnly, rv.PartnerID); err == nil ||
		!strings.Contains(err.Error(), "cannot do DecryptRSAOAEP") {
		t.Errorf("LOA refusal = %v, want cannot do DecryptRSAOAEP", err)
	}
}

func TestDelegateWrongLengthSharedSecretRefused(t *testing.T) {
	d5, _, pq := loadDelegateVectors(t)
	for _, v := range []delegateVector{d5, pq} {
		d := &fixedSecretDelegate{n: 33}
		_, err := DecryptSessionWith(v.Share, v.Envelope, d, v.PartnerID)
		if err == nil {
			t.Fatalf("%s: expected refusal of a 33-byte secret", v.Share.Alg)
		}
		want := `key source "test-fixed" returned a 33-byte shared secret;`
		if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "32 bytes with no KDF applied") {
			t.Errorf("error = %q, want it to contain %q and the 32-byte explanation", err, want)
		}
	}
}

func TestDecryptSessionWithNilRefused(t *testing.T) {
	d5, _, _ := loadDelegateVectors(t)
	if _, err := DecryptSessionWith(d5.Share, d5.Envelope, nil, d5.PartnerID); err == nil {
		t.Error("expected error for nil delegate")
	}
}

func TestDecryptLoaEncryptedWithDelegate(t *testing.T) {
	// The LOA is wrapped to the same key_id as the address envelope, so the
	// same delegate must open it. The session vector stands in for the sealed
	// document: what is under test is the unwrap, which is identical.
	_, rv, _ := loadDelegateVectors(t)
	d := &rsaDelegate{pkcs8B64: rv.PKCS8B64}
	le := LoaEncrypted{SessionEnvelope: rv.Envelope, SessionKeyShare: rv.Share}
	viaOps, err := DecryptLoaEncryptedWith(le, d, rv.PartnerID)
	if err != nil {
		t.Fatalf("DecryptLoaEncryptedWith: %v", err)
	}
	viaKey, err := DecryptLoaEncrypted(le, rv.PKCS8B64, rv.PartnerID)
	if err != nil {
		t.Fatalf("DecryptLoaEncrypted: %v", err)
	}
	if !reflect.DeepEqual(viaOps, viaKey) {
		t.Errorf("delegate LOA %+v differs from key LOA %+v", viaOps, viaKey)
	}
	if d.calls != 1 {
		t.Errorf("DecryptRSAOAEP called %d times, want 1", d.calls)
	}
}

func TestHandlerWithPrivateKeyOperations(t *testing.T) {
	t.Run("D5 address.updated and loa_encrypted go through the delegate", func(t *testing.T) {
		bodyStr := v2Dispatch(t, "Timothy Hooper", "Timothy Hooper", ecdhPartnerID, nil, 4242, nil)
		d := &ecdhDelegate{pkcs8B64: ecdhPrivKeyB64}
		var got UpdateEvent
		h := NewHandler(tvSecret, "", func(e UpdateEvent) error {
			got = e
			return nil
		}).WithRequireLoa(false).WithPrivateKeyOperations(d)
		bodyStr, headers := signAndHeaders(tvSecret, bodyStr, "d5-ops-1")
		status, resp := h.Handle(bodyStr, headers)
		if status != 200 || resp["ok"] != true {
			t.Fatalf("status=%d resp=%v, want 200 ok", status, resp)
		}
		if got.Address.Street != "42 Wallaby Way" {
			t.Errorf("Address.Street = %q, want 42 Wallaby Way", got.Address.Street)
		}
		if got.LoaRef == "" {
			t.Error("expected loa_ref from loa_encrypted via the delegate")
		}
		if d.calls != 2 {
			t.Errorf("DeriveSharedSecret called %d times, want 2 (envelope + LOA)", d.calls)
		}
	})

	t.Run("legacy address_encrypted is refused by name", func(t *testing.T) {
		body, _ := json.Marshal(map[string]any{
			"event":              "address.updated",
			"oneaddress_version": "2026.1",
			"partner_id":         ecdhPartnerID,
			"address_encrypted":  map[string]any{"ciphertext": "AA", "iv": "AA", "ephemeralPublicKey": "AA"},
		})
		bodyStr := string(body)
		h := NewHandler(tvSecret, "", func(UpdateEvent) error { return nil }).WithRequireLoa(false).
			WithPrivateKeyOperations(nameOnly{})
		bodyStr, headers := signAndHeaders(tvSecret, bodyStr, "legacy-ops-1")
		status, resp := h.Handle(bodyStr, headers)
		msg, _ := resp["error"].(string)
		if status != 500 || !strings.Contains(msg, `"test-empty"`) || !strings.Contains(msg, "session envelopes only") {
			t.Errorf("status=%d resp=%v, want 500 naming the delegate", status, resp)
		}
	})
}
