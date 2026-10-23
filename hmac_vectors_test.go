package oneaddress

// Pins the Go SDK's retyped HMAC conformance constants against the CANONICAL
// vector file, `packages/protocol/src/test-vectors.json`.
//
// Why this file exists
// --------------------
// The other four SDKs read the `hmac_sha256` vectors straight out of that JSON:
// Java (SignatureVerifierTest), Python (test_verify.py), C# (TestVectors.cs)
// and the TypeScript protocol suite. Go was the exception - `oneaddress_test.go`
// retypes the secret, timestamp, bodies and expected digests as literals.
//
// Retyped constants are not wrong; they are UNPINNED. If the canonical vectors
// were ever regenerated, four SDKs would move with them and Go would keep
// passing against the old values - reporting conformance to a protocol version
// nothing else implements any more. That is the drift a vector file exists to
// prevent, so the one implementation that does not read it is the one place the
// mechanism does not work.
//
// The constants are deliberately NOT replaced with file reads. Keeping them
// literal keeps `TestVerifySignature_Conformance` readable and independent of
// file layout; this test makes them honest by asserting they still match the
// source of truth. If it fails, the fix is to update the constants to whatever
// the JSON now says - never the other way round.

import (
	"encoding/json"
	"os"
	"testing"
)

type hmacVector struct {
	ID             string `json:"id"`
	Description    string `json:"description"`
	SigningFormat  string `json:"signing_format"`
	Secret         string `json:"secret"`
	Timestamp      string `json:"timestamp"`
	Body           string `json:"body"`
	SignedMaterial string `json:"signed_material"`
	ExpectedHex    string `json:"expected_hex"`
}

func loadHMACVectors(t *testing.T) map[string]hmacVector {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatalf("read canonical test vectors: %v", err)
	}
	var doc struct {
		HMAC []hmacVector `json:"hmac_sha256"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse canonical test vectors: %v", err)
	}
	if len(doc.HMAC) < 3 {
		t.Fatalf("expected at least 3 hmac_sha256 vectors, got %d - "+
			"an empty or truncated set would make every assertion below vacuous", len(doc.HMAC))
	}
	byID := make(map[string]hmacVector, len(doc.HMAC))
	for _, v := range doc.HMAC {
		byID[v.ID] = v
	}
	return byID
}

// The Go constants must equal the canonical vectors, field for field.
func TestHMACConstantsMatchCanonicalVectors(t *testing.T) {
	v := loadHMACVectors(t)

	one, ok := v["hmac-1"]
	if !ok {
		t.Fatal("canonical vector hmac-1 is missing")
	}
	two, ok := v["hmac-2"]
	if !ok {
		t.Fatal("canonical vector hmac-2 is missing")
	}
	three, ok := v["hmac-3"]
	if !ok {
		t.Fatal("canonical vector hmac-3 (the body-only counter-vector) is missing")
	}

	checks := []struct {
		name string
		got  string
		want string
	}{
		{"tvSecret", tvSecret, one.Secret},
		{"tvTimestamp", tvTimestamp, one.Timestamp},
		{"tvBody1", tvBody1, one.Body},
		{"tvBody2", tvBody2, two.Body},
		{"tvHMAC1", tvHMAC1, one.ExpectedHex},
		{"tvHMAC2", tvHMAC2, two.ExpectedHex},
		{"tvHMAC3BodyOnly", tvHMAC3BodyOnly, three.ExpectedHex},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s has drifted from the canonical vector:\n  go   = %q\n  json = %q\n"+
				"Update the Go constant to match packages/protocol/src/test-vectors.json, "+
				"not the other way round.", c.name, c.got, c.want)
		}
	}

	// The two vectors must not share a secret by accident - hmac-2 reuses
	// hmac-1's secret on purpose, and the Go constants collapse that into one
	// `tvSecret`. If the vectors ever diverge, that collapse becomes a silent
	// wrong-secret test.
	if two.Secret != one.Secret || three.Secret != one.Secret {
		t.Error("the canonical hmac vectors no longer share one secret, but the Go tests " +
			"collapse them into a single tvSecret constant. Split the constant.")
	}
	if three.Timestamp != one.Timestamp {
		t.Error("hmac-3 no longer shares hmac-1's timestamp, but the Go tests use a single " +
			"tvTimestamp for both. Split the constant.")
	}
}

// The contract the counter-vector encodes: signing the body ALONE must not
// verify. Asserted here against the canonical digest rather than a retyped one,
// so this survives a vector regeneration.
func TestBodyOnlySignatureNeverVerifies(t *testing.T) {
	v := loadHMACVectors(t)
	three := v["hmac-3"]

	if three.SigningFormat != "${body}" {
		t.Fatalf("hmac-3 is meant to be the body-only counter-vector, but its signing_format "+
			"is %q. Without a body-only vector nothing distinguishes an implementation that "+
			"signs the timestamp-prefixed payload from one that accepts either.", three.SigningFormat)
	}

	if VerifySignature(three.Body, three.ExpectedHex, three.Timestamp, three.Secret) {
		t.Error("VerifySignature accepted a body-only signature. Replay protection is gone: " +
			"a captured request stays valid forever, because nothing in the signed material " +
			"says when it was made.")
	}

	// …and the positive control, so this cannot pass by VerifySignature
	// rejecting everything.
	one := v["hmac-1"]
	if !VerifySignature(one.Body, one.ExpectedHex, one.Timestamp, one.Secret) {
		t.Error("VerifySignature rejected the canonical hmac-1 vector - the Go implementation " +
			"no longer agrees with the protocol the other four SDKs implement.")
	}
}
