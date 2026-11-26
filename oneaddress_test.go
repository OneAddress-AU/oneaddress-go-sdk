package oneaddress

// Protocol conformance tests for the OneAddress Go SDK.
//
// HMAC and ECDH vectors are sourced from the canonical test-vector suite at
// packages/protocol/src/test-vectors.json (version 2026.1).
//
// HMAC vectors are fully deterministic; ECDH vectors use pre-computed fixed
// keypairs so the expected ciphertext can be reproduced offline.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"time"
)

// ─── Protocol test-vector constants ────────────────────────────────────────

const (
	// Shared across all HMAC vectors.
	tvSecret    = "whsec_test_conformance_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tvTimestamp = "1748000000"

	// hmac-1 body
	tvBody1 = `{"event":"address.updated","oneaddress_version":"2026.1","version":"2026.1","partner_id":"a1b2c3d4-e5f6-7890-abcd-ef1234567890"}`
	// hmac-2 body
	tvBody2 = `{}`

	// Expected hex digests from test vectors.
	// hmac-1: HMAC-SHA256("1748000000.{body1}", secret)
	tvHMAC1 = "bca4ba03a95f9a2462122eabc56382fc5e251ca7aa8f9e92982cf1304118c562"
	// hmac-2: HMAC-SHA256("1748000000.{}", secret)
	tvHMAC2 = "452a60b40e25a4172d95cabba562934a54ea87aaca6ad0147836430455e553f8"
	// hmac-3: HMAC-SHA256("{body1}", secret)  — body-only, no timestamp prefix.
	// This MUST NOT verify through VerifySignature (which always prefixes timestamp).
	tvHMAC3BodyOnly = "b95815da9fb28983b40bb4229242a74a04840e4954d8eaa29d75b17883002fe1"

	// ECDH vectors — both use the same fixed partner keypair.
	ecdhPartnerID  = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
	ecdhPrivKeyB64 = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg9GZmsjn/4PJjkBAreqwDQiD5vkMNuca5txGknNfEX0ChRANCAASoWZiDdy3vcOgBHdYc7mlSv9tW1opSUtv1t36DQrAkZmSBSEainomFLNBnDTzO68tu+QldmfPQEd+xfLgx95OO"

	// ecdh-1: v2 path — hkdfSalt is present.
	ecdh1EphPub   = "BHNUKUsCh1/hLweQgd2a9tUUYcdt+wDSXyh9fwh0+y1LSrADw5TxXCoNdu5pQGjP5+vmPpmeHDZbgr8f4Yw5Ue8="
	ecdh1HKDFSalt = "xrEqO6lmGAy8p0BwmoDjFaiEDe1fMUXgRVhIb6fs4jw="
	ecdh1IV       = "hUVhMkh5/IaEMAuU"
	ecdh1Cipher   = "e2uF3lMDRijriRvfvuQOJggI+qkg4IZs3+Y+Ct1Y7o7tt5pPyv3Xdn9RYwuqgoNMUDfZaWL41xLvNkTGoUCY44JoA9+Bu8O6MtjIzOPBCjqu3BN4vABIBOBmGivqNlnHgcsR7dNnEl3Genfr6gmgmcVe"

	// ecdh-2: v1 legacy path — no hkdfSalt; fallback to 32-byte zero salt.
	ecdh2EphPub = "BJJr6kyawVFxyvI08wo0Vv0NYRiUoLRp4DgNH1NDrehMJAmea9hE2AVa+HeSO/EmH9UmHdz5eTFNiCi/WqTbb4M="
	ecdh2IV     = "q7B67SkkzQfhX3U0"
	ecdh2Cipher = "qnnHwKYHYNFTSb36NQONjATMW/KSUw5ZcEuNu9QLyFUGYOFzSO8RptrlJIwxM+KB3RmfARewAO9wO+ztLOE5igaJUPSaklddgt/xLR+2L9MvU4mBVxnJnpBa+rd5CWtpNjfdODgsn7D95ABB"
)

// ─── Helper ────────────────────────────────────────────────────────────────

// sign computes HMAC-SHA256(timestamp + "." + body, secret) — mirrors
// VerifySignature's internal signing formula.
func sign(secret, timestamp, body string) string {
	payload := timestamp + "." + body
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// ─── VerifySignature tests ─────────────────────────────────────────────────

func TestVerifySignature_Conformance(t *testing.T) {
	cases := []struct {
		name string
		body string
		sig  string
		want bool
	}{
		{
			name: "hmac-1 timestamp-prefixed signature verifies",
			body: tvBody1,
			sig:  tvHMAC1,
			want: true,
		},
		{
			name: "hmac-2 empty-body signature verifies",
			body: tvBody2,
			sig:  tvHMAC2,
			want: true,
		},
		{
			name: "hmac-3 body-only sig rejected (timestamp prefix required)",
			body: tvBody1,
			sig:  tvHMAC3BodyOnly,
			want: false,
		},
		{
			name: "wrong secret rejected",
			body: tvBody1,
			sig:  sign("wrong-secret", tvTimestamp, tvBody1),
			want: false,
		},
		{
			name: "tampered body rejected",
			body: `{"event":"tampered"}`,
			sig:  tvHMAC1,
			want: false,
		},
		{
			name: "invalid hex rejected",
			body: tvBody1,
			sig:  "notvalidhex",
			want: false,
		},
		{
			name: "all-zeros signature rejected",
			body: tvBody1,
			sig:  "0000000000000000000000000000000000000000000000000000000000000000",
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := VerifySignature(tc.body, tc.sig, tvTimestamp, tvSecret)
			if got != tc.want {
				t.Errorf("VerifySignature() = %v, want %v", got, tc.want)
			}
		})
	}
}

// ─── IsFreshTimestamp tests ────────────────────────────────────────────────

func TestIsFreshTimestamp(t *testing.T) {
	now := time.Now().Unix()

	cases := []struct {
		name string
		ts   string
		tol  int
		want bool
	}{
		{"current time accepted", fmt.Sprintf("%d", now), 300, true},
		{"4 min ago accepted", fmt.Sprintf("%d", now-240), 300, true},
		{"6 min ago rejected", fmt.Sprintf("%d", now-360), 300, false},
		{"4 min in future accepted", fmt.Sprintf("%d", now+240), 300, true},
		{"6 min in future rejected", fmt.Sprintf("%d", now+360), 300, false},
		{"epoch zero rejected", "0", 300, false},
		{"empty string rejected", "", 300, false},
		{"non-numeric rejected", "not-a-number", 300, false},
		{"negative rejected", "-1", 300, false},
		// S-L2: strconv.ParseInt would accept a leading '+' (fresh => true),
		// diverging from the other SDKs' `^\d+$` gate. isAllDigits rejects it.
		{"sign-prefixed fresh timestamp rejected", fmt.Sprintf("+%d", now), 300, false},
		{"decimal string rejected", fmt.Sprintf("%d.5", now), 300, false},
		{"exactly at boundary accepted", fmt.Sprintf("%d", now-300), 300, true},
		{"one second past boundary rejected", fmt.Sprintf("%d", now-301), 300, false},
		// 24 Oct 2026: at most twelve digits. Zero-padded, a fresh timestamp
		// still parses to now, so only the length bound refuses it.
		// Mutation: bound removed, RED.
		{"twelve digits accepted", fmt.Sprintf("00%d", now), 300, true},
		{"thirteen digits rejected", fmt.Sprintf("000%d", now), 300, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := IsFreshTimestamp(tc.ts, tc.tol)
			if got != tc.want {
				t.Errorf("IsFreshTimestamp(%q, %d) = %v, want %v", tc.ts, tc.tol, got, tc.want)
			}
		})
	}
}

// ─── VerifyWithGrace tests ─────────────────────────────────────────────────

func TestVerifyWithGrace(t *testing.T) {
	ts      := fmt.Sprintf("%d", time.Now().Unix())
	body    := `{"event":"address.updated","partner_id":"test"}`
	curr    := "current-webhook-secret"
	prev    := "previous-webhook-secret"
	other   := "completely-unrelated-secret"

	sigCurr  := sign(curr, ts, body)
	sigPrev  := sign(prev, ts, body)
	sigOther := sign(other, ts, body)

	future  := time.Now().Add(time.Hour)
	expired := time.Now().Add(-time.Minute)

	t.Run("valid current secret accepted", func(t *testing.T) {
		if !VerifyWithGrace(body, ts, sigCurr, curr, nil, nil) {
			t.Error("expected true for valid current secret")
		}
	})

	t.Run("valid previous within grace accepted", func(t *testing.T) {
		if !VerifyWithGrace(body, ts, sigPrev, curr, &prev, &future) {
			t.Error("expected true for valid previous secret within grace window")
		}
	})

	t.Run("valid previous but grace expired rejected", func(t *testing.T) {
		if VerifyWithGrace(body, ts, sigPrev, curr, &prev, &expired) {
			t.Error("expected false for previous secret outside grace window")
		}
	})

	t.Run("valid previous but nil graceUntil rejected", func(t *testing.T) {
		if VerifyWithGrace(body, ts, sigPrev, curr, &prev, nil) {
			t.Error("expected false for previous secret with nil graceUntil")
		}
	})

	t.Run("no previous secret falls through to false", func(t *testing.T) {
		if VerifyWithGrace(body, ts, sigPrev, curr, nil, &future) {
			t.Error("expected false when previous is nil even with valid grace")
		}
	})

	t.Run("wrong signature for both secrets rejected", func(t *testing.T) {
		if VerifyWithGrace(body, ts, sigOther, curr, &prev, &future) {
			t.Error("expected false when signature matches neither secret")
		}
	})
}

// ─── DecryptAddress tests ──────────────────────────────────────────────────

func TestDecryptAddress(t *testing.T) {
	t.Run("ecdh-1 v2 path (hkdfSalt present)", func(t *testing.T) {
		payload := EncryptedPayload{
			EphemeralPublicKey: ecdh1EphPub,
			IV:                 ecdh1IV,
			Ciphertext:         ecdh1Cipher,
			HKDFSalt:           ecdh1HKDFSalt,
		}
		result, err := DecryptAddress(payload, ecdhPrivKeyB64, ecdhPartnerID)
		if err != nil {
			t.Fatalf("DecryptAddress() unexpected error: %v", err)
		}

		want := map[string]string{
			"street":   "42 Collins Street",
			"suburb":   "Melbourne",
			"state":    "VIC",
			"postcode": "3000",
			"country":  "AU",
		}
		for field, wantVal := range want {
			gotVal, _ := result[field].(string)
			if gotVal != wantVal {
				t.Errorf("field %q = %q, want %q", field, gotVal, wantVal)
			}
		}
	})

	t.Run("ecdh-2 v1 legacy path (no hkdfSalt — zero salt fallback)", func(t *testing.T) {
		payload := EncryptedPayload{
			EphemeralPublicKey: ecdh2EphPub,
			IV:                 ecdh2IV,
			Ciphertext:         ecdh2Cipher,
			// HKDFSalt intentionally absent — legacy blob
		}
		result, err := DecryptAddress(payload, ecdhPrivKeyB64, ecdhPartnerID)
		if err != nil {
			t.Fatalf("DecryptAddress() unexpected error: %v", err)
		}

		want := map[string]string{
			"street":   "1 Martin Place",
			"suburb":   "Sydney",
			"state":    "NSW",
			"postcode": "2000",
			"country":  "AU",
		}
		for field, wantVal := range want {
			gotVal, _ := result[field].(string)
			if gotVal != wantVal {
				t.Errorf("field %q = %q, want %q", field, gotVal, wantVal)
			}
		}
	})

	t.Run("wrong partner ID changes HKDF info — AES-GCM authentication fails", func(t *testing.T) {
		payload := EncryptedPayload{
			EphemeralPublicKey: ecdh1EphPub,
			IV:                 ecdh1IV,
			Ciphertext:         ecdh1Cipher,
			HKDFSalt:           ecdh1HKDFSalt,
		}
		_, err := DecryptAddress(payload, ecdhPrivKeyB64, "wrong-partner-id")
		if err == nil {
			t.Error("expected error for wrong partner ID (different HKDF info)")
		}
	})

	t.Run("invalid private key rejected", func(t *testing.T) {
		payload := EncryptedPayload{
			EphemeralPublicKey: ecdh1EphPub,
			IV:                 ecdh1IV,
			Ciphertext:         ecdh1Cipher,
			HKDFSalt:           ecdh1HKDFSalt,
		}
		_, err := DecryptAddress(payload, "aGVsbG8=", ecdhPartnerID) // "hello" — not a PKCS8 key
		if err == nil {
			t.Error("expected error for invalid private key")
		}
	})

	t.Run("tampered ciphertext rejected by AES-GCM auth tag", func(t *testing.T) {
		// Flip the first byte of the ciphertext (after base64 decoding, first char changes)
		tampered := "AAAA" + ecdh1Cipher[4:]
		payload := EncryptedPayload{
			EphemeralPublicKey: ecdh1EphPub,
			IV:                 ecdh1IV,
			Ciphertext:         tampered,
			HKDFSalt:           ecdh1HKDFSalt,
		}
		_, err := DecryptAddress(payload, ecdhPrivKeyB64, ecdhPartnerID)
		if err == nil {
			t.Error("expected error for tampered ciphertext")
		}
	})
}
