package main

// Hybrid post-quantum request signing.
//
// An approved key may carry an ML-DSA-65 public key (FIPS 204, pure mode, empty context) beside its
// Ed25519 key. Every request signed by such a key must then carry BOTH signatures over the same FS1
// canonical string: X-FS-Sign (Ed25519) and X-FS-Sign-PQ (ML-DSA-65). A missing or invalid ML-DSA
// signature is a rejection; there is no downgrade to Ed25519 alone. Keys enrolled without an ML-DSA
// key (only with enroll-key --allow-classical) are checked with Ed25519 alone.

import (
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
	"sync"
)

const (
	// Go canonicalises header names, so Get/Set with either spelling work.
	hdrSignPQ = "X-Fs-Sign-Pq" // "X-FS-Sign-PQ": base64 ML-DSA-65 over the FS1 canonicalString

	mldsa65PublicKeySize = 1952
	mldsa65SignatureSize = 3309
	// Standard base64 lengths of the raw encodings (no line breaks).
	mldsa65PublicKeyB64Len = 2604 // 4 * ceil(1952/3)
	mldsa65SignatureB64Len = 4412 // 4 * 3309/3
)

var (
	pqProbeOnce sync.Once
	pqProbeOK   bool
)

// pqAvailable reports whether this build can check ML-DSA-65 signatures. crypto/mldsa is
// unavailable under the FIPS 140-3 Go Cryptographic Module v1.0.0, so probe once instead of
// trusting the toolchain version alone. When it is unavailable, keys with an ML-DSA key are
// refused (fail closed) rather than checked with Ed25519 alone.
func pqAvailable() bool {
	pqProbeOnce.Do(func() {
		_, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, mldsa.PrivateKeySize))
		pqProbeOK = err == nil
	})
	return pqProbeOK
}

// decodeMLDSAPublicKeyB64 strictly decodes a base64 raw ML-DSA-65 public key (1952 bytes) and
// confirms that it is a valid encoding.
func decodeMLDSAPublicKeyB64(encoded string) ([]byte, error) {
	if len(encoded) != mldsa65PublicKeyB64Len {
		return nil, fmt.Errorf("invalid ML-DSA-65 public key")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != mldsa65PublicKeySize {
		return nil, fmt.Errorf("invalid ML-DSA-65 public key")
	}
	if pqAvailable() {
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw); err != nil {
			return nil, fmt.Errorf("invalid ML-DSA-65 public key")
		}
	}
	return raw, nil
}

// decodeMLDSASignatureB64 strictly decodes a base64 raw ML-DSA-65 signature (3309 bytes). The
// length is bounded before decoding so hostile headers cannot amplify work.
func decodeMLDSASignatureB64(encoded string) ([]byte, error) {
	if len(encoded) != mldsa65SignatureB64Len {
		return nil, fmt.Errorf("invalid ML-DSA-65 signature")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != mldsa65SignatureSize {
		return nil, fmt.Errorf("invalid ML-DSA-65 signature")
	}
	return raw, nil
}

// mldsaVerify checks a pure ML-DSA-65 (empty context) signature over msg by the raw public key pub.
func mldsaVerify(pub, msg, sig []byte) error {
	if !pqAvailable() {
		return fmt.Errorf("post-quantum signatures are unavailable in this build")
	}
	if len(pub) != mldsa65PublicKeySize || len(sig) != mldsa65SignatureSize {
		return fmt.Errorf("invalid ML-DSA-65 key or signature size")
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub)
	if err != nil {
		return fmt.Errorf("invalid ML-DSA-65 public key")
	}
	if err := mldsa.Verify(pk, msg, sig, nil); err != nil {
		return fmt.Errorf("ML-DSA-65 signature mismatch")
	}
	return nil
}
