package main

// FrontierStack request-signing verifier (spec "FS1"). Every request may carry
// an Ed25519 signature from an approved per-device key, plus an ML-DSA-65
// signature when that key has an ML-DSA key (hybrid rule, see pq.go); a leaked
// bearer token alone is then useless. Clients must build canonicalString
// byte-for-byte as below.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxApprovedKeys = 128
	maxSeenNonces   = 4096
)

const (
	signVersion = "FS1"
	hdrKey      = "X-Fs-Key" // Go canonicalises header names; this is "X-FS-Key"
	hdrTime     = "X-Fs-Timestamp"
	hdrNonce    = "X-Fs-Nonce"
	hdrSign     = "X-Fs-Sign"
	signSkew    = 60 * time.Second
)

// canonicalString builds the exact bytes that get signed/verified.
func canonicalString(method, target, ts, nonce string, body []byte) string {
	bodySHA := sha256.Sum256(body)
	return strings.Join([]string{
		signVersion,
		strings.ToUpper(method),
		target,
		ts,
		nonce,
		hex.EncodeToString(bodySHA[:]),
	}, "\n")
}

// keyIDFor derives the allow-list id from a raw Ed25519 public key.
func keyIDFor(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

// ApprovedKey is one entry in the agent's allow-list.
type ApprovedKey struct {
	KeyID     string `json:"keyID"`
	PublicKey string `json:"publicKeyBase64"`
	Label     string `json:"label"`
	AddedAt   string `json:"addedAt"`
	ReadOnly  bool   `json:"readOnly"`
	// MLDSAPub is the key's ML-DSA-65 public key (base64 of the raw 1952-byte encoding). When
	// present, every request signed by this key must also carry a valid X-FS-Sign-PQ (no downgrade).
	MLDSAPub string `json:"mldsaPub,omitempty"`
}

// keyStore holds approved keys and a replay-nonce cache, persisted to disk.
type keyStore struct {
	mu   sync.Mutex
	keys map[string]ApprovedKey // keyID -> key
	seen map[string]time.Time   // nonce -> first-seen
	path string
}

func newKeyStore(path string) (*keyStore, error) {
	ks := &keyStore{keys: map[string]ApprovedKey{}, seen: map[string]time.Time{}, path: path}
	if err := ks.load(); err != nil {
		return nil, err
	}
	return ks, nil
}

func (ks *keyStore) load() error {
	data, err := readRegularFileBounded(ks.path, maxPrivateStateBytes)
	if err != nil {
		if _, statErr := os.Lstat(ks.path); os.IsNotExist(statErr) {
			return nil
		}
		return fmt.Errorf("approved-key store cannot be read safely")
	}
	var list []ApprovedKey
	if len(data) == 0 || json.Unmarshal(data, &list) != nil || len(list) > maxApprovedKeys {
		return fmt.Errorf("approved-key store is invalid")
	}
	for _, k := range list {
		raw, decodeErr := base64.StdEncoding.DecodeString(k.PublicKey)
		_, addedAtErr := time.Parse(time.RFC3339, k.AddedAt)
		if decodeErr != nil || len(raw) != ed25519.PublicKeySize ||
			keyIDFor(ed25519.PublicKey(raw)) != k.KeyID || !validKeyLabel(k.Label) ||
			!k.ReadOnly || len(k.AddedAt) > 64 || addedAtErr != nil {
			return fmt.Errorf("approved-key store contains an invalid entry")
		}
		if k.MLDSAPub != "" {
			if _, pqErr := decodeMLDSAPublicKeyB64(k.MLDSAPub); pqErr != nil {
				return fmt.Errorf("approved-key store contains an invalid entry")
			}
		}
		if _, exists := ks.keys[k.KeyID]; exists {
			return fmt.Errorf("approved-key store contains a duplicate key")
		}
		ks.keys[k.KeyID] = k
	}
	return nil
}

func (ks *keyStore) save() error {
	list := make([]ApprovedKey, 0, len(ks.keys))
	for _, k := range ks.keys {
		list = append(list, k)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].KeyID < list[j].KeyID })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return writePrivateFileAtomicVerified(ks.path, data)
}

func (ks *keyStore) count() int {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return len(ks.keys)
}

// add validates and stores a public key (keyID is always re-derived, never trusted). mldsaB64 is
// the key's ML-DSA-65 public key, or "" for a classical-only key. Re-enrolling a key never detaches
// its ML-DSA key, and a different ML-DSA key is refused rather than silently replacing the pinned one.
func (ks *keyStore) add(pubB64, mldsaB64, label string) (ApprovedKey, error) {
	if len(pubB64) > 256 || !validKeyLabel(label) {
		return ApprovedKey{}, fmt.Errorf("invalid public key or label")
	}
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return ApprovedKey{}, fmt.Errorf("invalid public key")
	}
	if mldsaB64 != "" {
		if _, err := decodeMLDSAPublicKeyB64(mldsaB64); err != nil {
			return ApprovedKey{}, fmt.Errorf("invalid ML-DSA-65 public key (base64 of the raw 1952-byte key)")
		}
	}
	k := ApprovedKey{
		KeyID:     keyIDFor(ed25519.PublicKey(raw)),
		PublicKey: pubB64,
		Label:     label,
		AddedAt:   time.Now().UTC().Format(time.RFC3339),
		ReadOnly:  true,
		MLDSAPub:  mldsaB64,
	}
	ks.mu.Lock()
	if _, exists := ks.keys[k.KeyID]; !exists && len(ks.keys) >= maxApprovedKeys {
		ks.mu.Unlock()
		return ApprovedKey{}, fmt.Errorf("approved key limit reached")
	}
	prior, existed := ks.keys[k.KeyID]
	if existed && prior.MLDSAPub != "" {
		if k.MLDSAPub != "" && k.MLDSAPub != prior.MLDSAPub {
			ks.mu.Unlock()
			return ApprovedKey{}, fmt.Errorf("this key already has a different ML-DSA-65 key; remove its entry from keys.json to change it")
		}
		k.MLDSAPub = prior.MLDSAPub
	}
	ks.keys[k.KeyID] = k
	if err := ks.save(); err != nil {
		if existed {
			ks.keys[k.KeyID] = prior
		} else {
			delete(ks.keys, k.KeyID)
		}
		ks.mu.Unlock()
		return ApprovedKey{}, fmt.Errorf("could not persist approved key")
	}
	ks.mu.Unlock()
	return k, nil
}

func validKeyLabel(label string) bool {
	label = strings.TrimSpace(label)
	return label != "" && len(label) <= 120 && !hasControlCharacter(label)
}

// validKeyID accepts exactly what keyIDFor produces: 32 lower-case hex characters.
func validKeyID(keyID string) bool {
	if len(keyID) != 32 {
		return false
	}
	for _, r := range keyID {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// registerNonce returns false if the nonce was already seen within the window.
func (ks *keyStore) registerNonce(nonce string, now time.Time) bool {
	cutoff := now.Add(-2 * signSkew)
	for n, t := range ks.seen {
		if t.Before(cutoff) {
			delete(ks.seen, n)
		}
	}
	if t, ok := ks.seen[nonce]; ok && t.After(cutoff) {
		return false
	}
	if len(ks.seen) >= maxSeenNonces {
		return false
	}
	ks.seen[nonce] = now
	return true
}

// signResult reports the outcome of verifying a request.
type signResult int

const (
	signUnsigned signResult = iota // no FS1 headers — caller may fall back to token
	signOK                         // valid signature from an approved key
	signFailed                     // FS1 headers present but invalid
)

// verifySigned checks the FS1 headers for a request. `target` is the request
// URI (path?query) exactly as the client signed it. hSignPQ is X-FS-Sign-PQ, which
// is required when the approved key has an ML-DSA-65 key (see pq.go).
func (ks *keyStore) verifySigned(method, target string, body []byte, hKey, hTime, hNonce, hSign, hSignPQ string, now time.Time) (signResult, *ApprovedKey, string) {
	if hKey == "" && hSign == "" && hTime == "" && hNonce == "" {
		if hSignPQ != "" {
			return signFailed, nil, "incomplete signing headers"
		}
		return signUnsigned, nil, ""
	}
	if hKey == "" || hSign == "" || hTime == "" || hNonce == "" {
		return signFailed, nil, "incomplete signing headers"
	}
	// Bound and syntax-check every header before decoding or looking up state, so hostile
	// headers cannot amplify work or output.
	if !validKeyID(hKey) {
		return signFailed, nil, "invalid signing key id"
	}
	if len(hTime) > 20 {
		return signFailed, nil, "invalid signing timestamp"
	}
	for _, r := range hTime {
		if r < '0' || r > '9' {
			return signFailed, nil, "invalid signing timestamp"
		}
	}
	if len(hNonce) < 8 || len(hNonce) > 128 {
		return signFailed, nil, "invalid signing nonce"
	}
	for _, r := range hNonce {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_') {
			return signFailed, nil, "invalid signing nonce"
		}
	}
	// An Ed25519 signature is exactly 64 bytes, encoded as 88 standard-base64 characters.
	if len(hSign) != 88 {
		return signFailed, nil, "invalid signing signature"
	}
	if hSignPQ != "" && len(hSignPQ) != mldsa65SignatureB64Len {
		return signFailed, nil, "invalid post-quantum signature"
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	approved, ok := ks.keys[hKey]
	if !ok {
		return signFailed, nil, "signing key not approved"
	}
	tsInt, err := strconv.ParseInt(hTime, 10, 64)
	if err != nil {
		return signFailed, nil, "bad timestamp"
	}
	delta := now.Unix() - tsInt
	if delta < 0 {
		delta = -delta
	}
	if delta > int64(signSkew.Seconds()) {
		return signFailed, nil, "timestamp outside window"
	}
	raw, err := base64.StdEncoding.DecodeString(approved.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return signFailed, nil, "stored key invalid"
	}
	sig, err := base64.StdEncoding.DecodeString(hSign)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return signFailed, nil, "bad signature encoding"
	}
	canonical := canonicalString(method, target, hTime, hNonce, body)
	if !ed25519.Verify(ed25519.PublicKey(raw), []byte(canonical), sig) {
		return signFailed, nil, "signature mismatch"
	}
	if approved.MLDSAPub != "" {
		if hSignPQ == "" {
			return signFailed, nil, "post-quantum signature required for this key"
		}
		if !pqAvailable() {
			return signFailed, nil, "this key requires post-quantum verification, which this build cannot do"
		}
		pqPub, pubErr := decodeMLDSAPublicKeyB64(approved.MLDSAPub)
		pqSig, sigErr := decodeMLDSASignatureB64(hSignPQ)
		if pubErr != nil || sigErr != nil {
			return signFailed, nil, "bad post-quantum signature encoding"
		}
		if mldsaVerify(pqPub, []byte(canonical), pqSig) != nil {
			return signFailed, nil, "post-quantum signature mismatch"
		}
	}
	// Claim the nonce only after the signature is proven valid.
	if !ks.registerNonce(hNonce, now) {
		return signFailed, nil, "nonce replay"
	}
	return signOK, &approved, ""
}
