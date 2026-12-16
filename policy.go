// Copyright (c) 2026, Hanzo AI. All rights reserved.
// See the file LICENSE for licensing terms.

package tls

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
)

var (
	// ErrP256Forbidden is returned whenever an ECDSA/ECDH P-256 (secp256r1)
	// certificate, key, signature algorithm, or TLS key exchange group is encountered.
	ErrP256Forbidden = errors.New("tls: ECDSA P-256 (secp256r1) is forbidden")

	// ErrNilCertificate is returned when a nil certificate is passed to policy checks.
	ErrNilCertificate = errors.New("tls: nil certificate")

	// ErrNoPeerCertificates is returned when peer chain verification receives no certificates.
	ErrNoPeerCertificates = errors.New("tls: peer presented no certificates")
)

// VerifyCurveNoP256 rejects TLS key exchange groups that use NIST P-256 (secp256r1).
func VerifyCurveNoP256(curve tls.CurveID) error {
	switch curve {
	case tls.CurveP256, tls.SecP256r1MLKEM768:
		return fmt.Errorf("%w: curve %s", ErrP256Forbidden, curve)
	default:
		return nil
	}
}

// VerifyNoP256Key rejects any NIST P-256 (secp256r1) public or private key.
func VerifyNoP256Key(key any) error {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if k != nil && k.Curve == elliptic.P256() {
			return fmt.Errorf("%w: ecdsa public key on P-256", ErrP256Forbidden)
		}
	case *ecdsa.PrivateKey:
		if k != nil && k.Curve == elliptic.P256() {
			return fmt.Errorf("%w: ecdsa private key on P-256", ErrP256Forbidden)
		}
	case *ecdh.PublicKey:
		if k != nil && k.Curve() == ecdh.P256() {
			return fmt.Errorf("%w: ecdh public key on P-256", ErrP256Forbidden)
		}
	case *ecdh.PrivateKey:
		if k != nil && k.Curve() == ecdh.P256() {
			return fmt.Errorf("%w: ecdh private key on P-256", ErrP256Forbidden)
		}
	case crypto.Signer:
		if k != nil {
			return VerifyNoP256Key(k.Public())
		}
	}
	return nil
}

// VerifyNoP256 fails closed if cert is nil, holds a NIST P-256 public key,
// or was signed with ECDSAWithSHA256 (the P-256 signature algorithm).
func VerifyNoP256(cert *x509.Certificate) error {
	if cert == nil {
		return ErrNilCertificate
	}
	if err := VerifyNoP256Key(cert.PublicKey); err != nil {
		return fmt.Errorf("certificate %q: %w", cert.Subject.String(), err)
	}
	if cert.SignatureAlgorithm == x509.ECDSAWithSHA256 {
		return fmt.Errorf("certificate %q: %w: signature algorithm ECDSAWithSHA256", cert.Subject.String(), ErrP256Forbidden)
	}
	return nil
}

// VerifyPeerChainNoP256 is a tls.Config.VerifyPeerCertificate callback that
// parses all peer-presented certificates and inspects all verified chains,
// rejecting any NIST P-256 leaf, intermediate, or root certificate.
func VerifyPeerChainNoP256(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	if len(rawCerts) == 0 && len(verifiedChains) == 0 {
		return ErrNoPeerCertificates
	}
	for i, raw := range rawCerts {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return fmt.Errorf("tls: parse peer certificate %d: %w", i, err)
		}
		if err := VerifyNoP256(cert); err != nil {
			return err
		}
	}
	for _, chain := range verifiedChains {
		for _, cert := range chain {
			if err := VerifyNoP256(cert); err != nil {
				return err
			}
		}
	}
	return nil
}
