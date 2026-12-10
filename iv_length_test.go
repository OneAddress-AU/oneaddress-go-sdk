package oneaddress

import (
	"encoding/base64"
	"strings"
	"testing"
)

// A malformed legacy IV must come back as an error. gcm.Open panics on a
// nonce of the wrong length, so without the check this test panics.
func TestDecryptAddressRefusesWrongLengthIV(t *testing.T) {
	v := loadTransformVectors(t)
	e := v.Ecdh[0]
	for _, n := range []int{0, 1, 11, 13, 16} {
		payload := EncryptedPayload{
			EphemeralPublicKey: e.EphemeralPubKeyRaw,
			IV:                 base64.StdEncoding.EncodeToString(make([]byte, n)),
			Ciphertext:         e.Ciphertext,
			HKDFSalt:           e.HkdfSalt,
		}
		_, err := DecryptAddress(payload, e.PartnerPrivKeyPKCS8, e.PartnerID)
		if err == nil || !strings.Contains(err.Error(), "IV is") {
			t.Errorf("IV of %d bytes: err = %v, want an IV length error", n, err)
		}
	}
}
