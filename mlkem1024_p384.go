package oneaddress

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha3"
	"fmt"
)

// mlkem1024P384SessionAlg is the second post-quantum hybrid wrap: ML-KEM-1024
// with P-384 (MLKEM1024-P384, draft-irtf-cfrg-concrete-hybrid-kems). The wrap
// after the KEM is the X-Wing one, with a pq2-scoped HKDF info.
const mlkem1024P384SessionAlg = "MLKEM1024P384+HKDF-SHA256+A256GCM"

const (
	mlkem1024P384SeedSize = 32
	mlkem1024CTSize       = 1568
	p384PointSize         = 97
	mlkem1024P384CTSize   = mlkem1024CTSize + p384PointSize // 1665
	mlkem1024P384Label    = "MLKEM1024-P384"
)

// MLKEM1024P384Decapsulator performs ML-KEM-1024 + P-384 decapsulation for the
// MLKEM1024P384+HKDF-SHA256+A256GCM wrap. kemCiphertext is the share's epk,
// decoded (1665 bytes); the return is the raw 32-byte shared secret with NO KDF
// applied.
type MLKEM1024P384Decapsulator interface {
	DecapsulateMLKEM1024P384(kemCiphertext []byte) ([]byte, error)
}

// mlkem1024P384Decapsulate recovers the 32-byte hybrid shared secret:
//
//	expanded = SHAKE256(seed, 112): ML-KEM-1024 d||z (64), P-384 scalar (48)
//	ss_M     = ML-KEM-1024.Decaps(dk, ct[:1568])
//	ss_P     = ECDH(p_sk, ct[1568:]), the 48-byte X coordinate
//	shared   = SHA3-256(ss_M || ss_P || ct_P || pk_P || "MLKEM1024-P384")
func mlkem1024P384Decapsulate(kemCt, seed []byte) ([]byte, error) {
	if len(seed) != mlkem1024P384SeedSize {
		return nil, fmt.Errorf("oneaddress: ML-KEM-1024 + P-384 secret must be %d bytes, got %d", mlkem1024P384SeedSize, len(seed))
	}
	if len(kemCt) != mlkem1024P384CTSize {
		return nil, fmt.Errorf("oneaddress: ML-KEM-1024 + P-384 KEM ciphertext must be %d bytes, got %d", mlkem1024P384CTSize, len(kemCt))
	}
	expanded := sha3.SumSHAKE256(seed, 112)

	dk, err := mlkem.NewDecapsulationKey1024(expanded[:64])
	if err != nil {
		return nil, fmt.Errorf("oneaddress: ML-KEM-1024 key: %w", err)
	}
	ssM, err := dk.Decapsulate(kemCt[:mlkem1024CTSize])
	if err != nil {
		return nil, fmt.Errorf("oneaddress: ML-KEM-1024 decapsulate: %w", err)
	}

	// NewPrivateKey refuses a zero scalar or one not below the group order,
	// which is the draft's rejection with a single 48-byte window.
	pSK, err := ecdh.P384().NewPrivateKey(expanded[64:112])
	if err != nil {
		return nil, fmt.Errorf("oneaddress: seed yields no valid P-384 scalar: %w", err)
	}
	ctP := kemCt[mlkem1024CTSize:]
	peer, err := ecdh.P384().NewPublicKey(ctP)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: P-384 ciphertext point: %w", err)
	}
	ssP, err := pSK.ECDH(peer)
	if err != nil {
		return nil, fmt.Errorf("oneaddress: P-384 ECDH: %w", err)
	}

	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssP)
	h.Write(ctP)
	h.Write(pSK.PublicKey().Bytes())
	h.Write([]byte(mlkem1024P384Label))
	return h.Sum(nil), nil
}

// mlkem1024P384WrapInfo is the HKDF info for the ML-KEM-1024 + P-384 wrap.
func mlkem1024P384WrapInfo(partnerID string) []byte {
	return []byte("oneaddress:session-key-wrap:pq2:" + partnerID)
}
