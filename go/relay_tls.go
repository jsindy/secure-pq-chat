package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"time"
)

// All endpoint secrets remain in memory. The admission invite stores only the
// leaf certificate hash, not its private key or either room passphrase.
func relayTLSBase() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, SessionTicketsDisabled: true}
}

func newRelayTLSHost(now time.Time) (*tls.Config, [32]byte, error) {
	var pin [32]byte
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, pin, err
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil || serial.Sign() == 0 {
		return nil, pin, errors.New("could not generate certificate serial")
	}
	leaf := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
	if e != nil {
		return nil, pin, e
	}
	pin = sha256.Sum256(der)
	cfg := relayTLSBase()
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}
	return cfg, pin, nil
}

func relayTLSJoin(pin [32]byte) *tls.Config {
	cfg := relayTLSBase()
	// Replace PKI validation with the exact leaf hash from the invite. TLS
	// still verifies CertificateVerify before reporting a successful handshake.
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		if pin == [32]byte{} || len(s.PeerCertificates) != 1 {
			return errors.New("unexpected host identity")
		}
		leaf := s.PeerCertificates[0]
		got := sha256.Sum256(leaf.Raw)
		now := time.Now()
		if subtle.ConstantTimeCompare(got[:], pin[:]) != 1 || leaf.PublicKeyAlgorithm != x509.Ed25519 ||
			now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) || leaf.IsCA {
			return errors.New("invite does not match a valid host certificate")
		}
		return nil
	}
	return cfg
}

func checkRelayTLS(c *tls.Conn) error {
	s := c.ConnectionState()
	if !s.HandshakeComplete || s.Version != tls.VersionTLS13 || s.CurveID != tls.X25519MLKEM768 {
		return errors.New("relay session did not negotiate required hybrid TLS")
	}
	return nil
}

func exportRelayP2PKey(c *tls.Conn) ([32]byte, error) {
	var key [32]byte
	s := c.ConnectionState()
	raw, err := s.ExportKeyingMaterial("EXPORTER-tailcat-v4-p2p", nil, 32)
	if err != nil || len(raw) != 32 {
		return key, errors.New("failed to export TLS P2P key")
	}
	copy(key[:], raw)
	zeroBytes(raw)
	return key, nil
}
