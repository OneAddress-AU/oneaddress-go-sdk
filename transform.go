package oneaddress

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	gohkdf "golang.org/x/crypto/hkdf"
)

// TransformAddress and TransformSession decrypt an incoming OneAddress payload
// and IMMEDIATELY re-encrypt the plaintext to a different ECDH P-256 recipient
// public key (e.g. your KMS/HSM key). The plaintext is held in memory only for
// the duration of the call and is never returned — the functions return fresh
// ciphertext only, so your app tier can relay dispatches into KMS-encrypted
// storage without handling the plaintext address.
//
// The re-encryption mirrors the OneAddress dispatch crypto (ephemeral ECDH
// P-256 → HKDF-SHA256 with a fresh 32-byte salt → AES-256-GCM), so the output
// is the same wire shape as an address_encrypted blob and decrypts with
// DecryptAddress under the transform's HKDF info string:
//   - TransformAddress → info "oneaddress:transform:{partnerID}"
//   - TransformSession → info "oneaddress:transform-session:{partnerID}"

// loadECDHPublicKey parses an EC P-256 public key from SPKI PEM or bare base64
// DER and converts it to an *ecdh.PublicKey.
func loadECDHPublicKey(recipientSpki string) (*ecdh.PublicKey, error) {
	s := recipientSpki
	s = strings.ReplaceAll(s, "-----BEGIN PUBLIC KEY-----", "")
	s = strings.ReplaceAll(s, "-----END PUBLIC KEY-----", "")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.TrimSpace(s)

	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		if der, err = base64.RawStdEncoding.DecodeString(s); err != nil {
			return nil, fmt.Errorf("oneaddress: decode recipient SPKI base64: %w", err)
		}
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: parse recipient SPKI: %w", err)
	}
	ecdsaPub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("oneaddress: recipient key is not an ECDSA/ECDH public key")
	}
	ecdhPub, err := ecdsaPub.ECDH()
	if err != nil {
		return nil, fmt.Errorf("oneaddress: convert recipient key to ECDH: %w", err)
	}
	return ecdhPub, nil
}

// reEncryptForRecipient encrypts plaintext to an ECDH P-256 recipient public key
// using a fresh ephemeral keypair (forward secrecy), HKDF-SHA256 with a random
// 32-byte salt + the supplied info, and AES-256-GCM.
func reEncryptForRecipient(plaintext []byte, recipientSpki string, info []byte) (EncryptedPayload, error) {
	recipientPub, err := loadECDHPublicKey(recipientSpki)
	if err != nil {
		return EncryptedPayload{}, err
	}

	ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return EncryptedPayload{}, fmt.Errorf("oneaddress: generate ephemeral key: %w", err)
	}
	shared, err := ephemeral.ECDH(recipientPub)
	if err != nil {
		return EncryptedPayload{}, fmt.Errorf("oneaddress: ECDH derive: %w", err)
	}

	salt := make([]byte, 32)
	if _, err = io.ReadFull(rand.Reader, salt); err != nil {
		return EncryptedPayload{}, fmt.Errorf("oneaddress: random salt: %w", err)
	}
	aesKey := make([]byte, 32)
	if _, err = io.ReadFull(gohkdf.New(sha256.New, shared, salt, info), aesKey); err != nil {
		return EncryptedPayload{}, fmt.Errorf("oneaddress: HKDF derive AES key: %w", err)
	}

	iv := make([]byte, 12)
	if _, err = io.ReadFull(rand.Reader, iv); err != nil {
		return EncryptedPayload{}, fmt.Errorf("oneaddress: random iv: %w", err)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return EncryptedPayload{}, fmt.Errorf("oneaddress: create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return EncryptedPayload{}, fmt.Errorf("oneaddress: create GCM: %w", err)
	}
	// gcm.Seal appends the 16-byte tag → ciphertext || tag (matches WebCrypto).
	ciphertextWithTag := gcm.Seal(nil, iv, plaintext, nil)

	return EncryptedPayload{
		EphemeralPublicKey: base64.StdEncoding.EncodeToString(ephemeral.PublicKey().Bytes()),
		IV:                 base64.StdEncoding.EncodeToString(iv),
		Ciphertext:         base64.StdEncoding.EncodeToString(ciphertextWithTag),
		HKDFSalt:           base64.StdEncoding.EncodeToString(salt),
	}, nil
}

// TransformAddress decrypts an address_encrypted payload and re-encrypts the
// plaintext to recipientSpkiPEM. The plaintext address is never returned.
func TransformAddress(payload EncryptedPayload, privateKeyPKCS8B64, partnerID, recipientSpkiPEM string) (EncryptedPayload, error) {
	plaintext, err := DecryptAddress(payload, privateKeyPKCS8B64, partnerID)
	if err != nil {
		return EncryptedPayload{}, err
	}
	pb, err := json.Marshal(plaintext)
	if err != nil {
		return EncryptedPayload{}, fmt.Errorf("oneaddress: marshal plaintext: %w", err)
	}
	return reEncryptForRecipient(pb, recipientSpkiPEM, []byte("oneaddress:transform:"+partnerID))
}

// TransformSession decrypts a D5 session_envelope and re-encrypts the recovered
// SessionData to recipientSpkiPEM. The plaintext is never returned.
func TransformSession(share SessionKeyShare, envelopeB64, privateKeyPKCS8B64, partnerID, recipientSpkiPEM string) (EncryptedPayload, error) {
	data, err := DecryptSession(share, envelopeB64, privateKeyPKCS8B64, partnerID)
	if err != nil {
		return EncryptedPayload{}, err
	}
	pb, err := json.Marshal(data)
	if err != nil {
		return EncryptedPayload{}, fmt.Errorf("oneaddress: marshal session data: %w", err)
	}
	return reEncryptForRecipient(pb, recipientSpkiPEM, []byte("oneaddress:transform-session:"+partnerID))
}
