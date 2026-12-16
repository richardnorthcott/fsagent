package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// loadOrCreateCert returns a TLS cert (reusing one in stateDir if present, else generating a
// self-signed ECDSA cert good for 10 years) and the SHA-256 fingerprint of its leaf DER, hex
// lower-case colon-free — what the FrontierStack app pins at enrollment (TOFU).
func loadOrCreateCert(stateDir string) (tls.Certificate, string, error) {
	if err := ensurePrivateDirectory(stateDir); err != nil {
		return tls.Certificate{}, "", err
	}
	certPath := filepath.Join(stateDir, "agent-cert.pem")
	keyPath := filepath.Join(stateDir, "agent-key.pem")

	certInfo, certStatErr := os.Lstat(certPath)
	keyInfo, keyStatErr := os.Lstat(keyPath)
	identityExists := certStatErr == nil || keyStatErr == nil
	if identityExists {
		if certStatErr != nil || keyStatErr != nil || !certInfo.Mode().IsRegular() || !keyInfo.Mode().IsRegular() {
			return tls.Certificate{}, "", fmt.Errorf("stored TLS identity is incomplete or not regular")
		}
		cpem, certReadErr := readRegularFileBounded(certPath, maxPrivateStateBytes)
		kpem, keyReadErr := readRegularFileBounded(keyPath, maxPrivateStateBytes)
		if certReadErr != nil || keyReadErr != nil {
			return tls.Certificate{}, "", fmt.Errorf("stored TLS identity cannot be read safely")
		}
		cert, parseErr := tls.X509KeyPair(cpem, kpem)
		if parseErr != nil {
			return tls.Certificate{}, "", fmt.Errorf("stored TLS identity is invalid")
		}
		fingerprint := fingerprintPEM(cpem)
		if fingerprint == "" {
			return tls.Certificate{}, "", fmt.Errorf("stored TLS certificate has no usable fingerprint")
		}
		if err := writePrivateFileAtomicVerified(certPath, cpem); err != nil {
			return tls.Certificate{}, "", err
		}
		if err := writePrivateFileAtomicVerified(keyPath, kpem); err != nil {
			return tls.Certificate{}, "", err
		}
		return cert, fingerprint, nil
	}
	if (certStatErr != nil && !os.IsNotExist(certStatErr)) || (keyStatErr != nil && !os.IsNotExist(keyStatErr)) {
		return tls.Certificate{}, "", fmt.Errorf("stored TLS identity cannot be inspected")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "FrontierStack Agent"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	cpem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	kpem := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	if err := writePrivateFileAtomicVerified(certPath, cpem); err != nil {
		return tls.Certificate{}, "", fmt.Errorf("persist TLS certificate: %w", err)
	}
	if err := writePrivateFileAtomicVerified(keyPath, kpem); err != nil {
		return tls.Certificate{}, "", fmt.Errorf("persist TLS private key: %w", err)
	}

	cert, err := tls.X509KeyPair(cpem, kpem)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return cert, fingerprintPEM(cpem), nil
}

func fingerprintPEM(cpem []byte) string {
	block, _ := pem.Decode(cpem)
	if block == nil {
		return ""
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}
