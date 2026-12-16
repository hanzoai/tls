// Copyright (c) 2026, Hanzo AI. All rights reserved.
// See the file LICENSE for licensing terms.

package tls

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"time"
)

// KeyAlgorithm identifies the signature key algorithm for generated or
// CA-issued certificates. NIST P-256 is intentionally excluded.
type KeyAlgorithm string

const (
	// KeyEd25519 is the default local non-P256 certificate key algorithm.
	KeyEd25519 KeyAlgorithm = "ed25519"
	// KeyP384 selects NIST P-384 (secp384r1) with ECDSAWithSHA384.
	KeyP384 KeyAlgorithm = "p384"
	// KeyMLDSA65 selects FIPS 204 ML-DSA-65 (issued via Trusty CA Authority).
	KeyMLDSA65 KeyAlgorithm = "ml-dsa-65"
	// KeyMLDSA87 selects FIPS 204 ML-DSA-87 (issued via Trusty CA Authority).
	KeyMLDSA87 KeyAlgorithm = "ml-dsa-87"
	// KeySLHDSA selects FIPS 205 SLH-DSA (issued via Trusty CA Authority).
	KeySLHDSA KeyAlgorithm = "slh-dsa"
)

var (
	// ErrAuthorityRequired is returned when a post-quantum signature algorithm
	// (ML-DSA / SLH-DSA) is requested from local self-signed generation rather
	// than through a Trusty CA Authority implementation.
	ErrAuthorityRequired = errors.New("tls: post-quantum certificate issuance requires a Trusty CA Authority")

	// ErrUnsupportedKeyAlgorithm is returned for unknown or disallowed key algorithms.
	ErrUnsupportedKeyAlgorithm = errors.New("tls: unsupported key algorithm")
)

// IssueRequest describes a certificate issuance request for an Authority
// such as Trusty CA / KubeCA.
type IssueRequest struct {
	CommonName   string
	Organization []string
	DNSNames     []string
	IPAddresses  []net.IP
	URIs         []*url.URL
	Algorithm    KeyAlgorithm
	TTL          time.Duration
	IsCA         bool
}

// IssuedCertificate holds PEM-encoded certificate artifacts returned by an Authority.
type IssuedCertificate struct {
	CertPEM   []byte
	KeyPEM    []byte
	ChainPEM  []byte
	Algorithm KeyAlgorithm
	Serial    string
	NotAfter  time.Time
}

// Authority defines the certificate authority issuance contract implemented by
// Trusty CA / KubeCA integrations for FIPS 204 (ML-DSA-65, ML-DSA-87),
// FIPS 205 (SLH-DSA), Ed25519, and P-384 certificates.
type Authority interface {
	Issue(ctx context.Context, req IssueRequest) (*IssuedCertificate, error)
	RootBundle(ctx context.Context) ([]byte, error)
}

// CertOptions controls local certificate generation via NewCertAndKeyBytes.
type CertOptions struct {
	CommonName   string
	Organization []string
	DNSNames     []string
	IPAddresses  []net.IP
	URIs         []*url.URL
	NotBefore    time.Time
	NotAfter     time.Time
	TTL          time.Duration
	IsCA         bool
	Algorithm    KeyAlgorithm
	Parent       *x509.Certificate
	ParentKey    crypto.Signer
}

// CertOption mutates CertOptions.
type CertOption func(*CertOptions)

// WithCommonName sets the X.509 Subject CommonName.
func WithCommonName(cn string) CertOption {
	return func(o *CertOptions) { o.CommonName = cn }
}

// WithOrganization sets the X.509 Subject Organization.
func WithOrganization(org ...string) CertOption {
	return func(o *CertOptions) { o.Organization = append([]string(nil), org...) }
}

// WithDNSNames sets Subject Alternative Name DNS entries.
func WithDNSNames(names ...string) CertOption {
	return func(o *CertOptions) { o.DNSNames = append([]string(nil), names...) }
}

// WithIPAddresses sets Subject Alternative Name IP entries.
func WithIPAddresses(ips ...net.IP) CertOption {
	return func(o *CertOptions) { o.IPAddresses = append([]net.IP(nil), ips...) }
}

// WithURIs sets Subject Alternative Name URI entries (e.g. SPIFFE IDs).
func WithURIs(uris ...*url.URL) CertOption {
	return func(o *CertOptions) { o.URIs = append([]*url.URL(nil), uris...) }
}

// WithTTL sets the certificate validity duration from NotBefore.
func WithTTL(d time.Duration) CertOption {
	return func(o *CertOptions) { o.TTL = d }
}

// WithIsCA marks the generated certificate as a Certificate Authority.
func WithIsCA() CertOption {
	return func(o *CertOptions) { o.IsCA = true }
}

// WithKeyAlgorithm selects the key algorithm (KeyEd25519 default, or KeyP384).
func WithKeyAlgorithm(alg KeyAlgorithm) CertOption {
	return func(o *CertOptions) { o.Algorithm = alg }
}

// WithParent signs the generated certificate with an existing non-P256 CA.
func WithParent(parent *x509.Certificate, parentKey crypto.Signer) CertOption {
	return func(o *CertOptions) {
		o.Parent = parent
		o.ParentKey = parentKey
	}
}

// NewCertAndKeyBytes generates a non-P256 X.509 certificate and PKCS#8 private
// key in PEM format. Defaults to Ed25519; supports P-384 via WithKeyAlgorithm(KeyP384).
func NewCertAndKeyBytes(opts ...CertOption) (certPEM, keyPEM []byte, err error) {
	cfg := CertOptions{
		CommonName:   "hanzo.local",
		Organization: []string{"Hanzo AI"},
		TTL:          365 * 24 * time.Hour,
		Algorithm:    KeyEd25519,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	var (
		pub    crypto.PublicKey
		signer crypto.Signer
	)
	switch cfg.Algorithm {
	case "", KeyEd25519:
		pubKey, privKey, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, nil, fmt.Errorf("tls: generate ed25519 key: %w", genErr)
		}
		pub, signer = pubKey, privKey
	case KeyP384:
		privKey, genErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if genErr != nil {
			return nil, nil, fmt.Errorf("tls: generate p384 key: %w", genErr)
		}
		pub, signer = privKey.Public(), privKey
	case KeyMLDSA65, KeyMLDSA87, KeySLHDSA:
		return nil, nil, fmt.Errorf("%w: %s", ErrAuthorityRequired, cfg.Algorithm)
	default:
		return nil, nil, fmt.Errorf("%w: %q", ErrUnsupportedKeyAlgorithm, cfg.Algorithm)
	}

	if cfg.Parent != nil {
		if err := VerifyNoP256(cfg.Parent); err != nil {
			return nil, nil, fmt.Errorf("tls: parent certificate rejected: %w", err)
		}
	}
	if cfg.ParentKey != nil {
		if err := VerifyNoP256Key(cfg.ParentKey); err != nil {
			return nil, nil, fmt.Errorf("tls: parent key rejected: %w", err)
		}
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("tls: generate serial number: %w", err)
	}

	notBefore := cfg.NotBefore
	if notBefore.IsZero() {
		notBefore = time.Now().UTC().Add(-5 * time.Minute)
	}
	notAfter := cfg.NotAfter
	if notAfter.IsZero() {
		ttl := cfg.TTL
		if ttl <= 0 {
			ttl = 365 * 24 * time.Hour
		}
		notAfter = notBefore.Add(ttl)
	}

	keyUsage := x509.KeyUsageDigitalSignature
	extKeyUsage := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	if cfg.IsCA {
		keyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cfg.CommonName,
			Organization: cfg.Organization,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              keyUsage,
		ExtKeyUsage:           extKeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  cfg.IsCA,
		DNSNames:              cfg.DNSNames,
		IPAddresses:           cfg.IPAddresses,
		URIs:                  cfg.URIs,
	}

	parent := tmpl
	signingKey := signer
	if cfg.Parent != nil && cfg.ParentKey != nil {
		parent = cfg.Parent
		signingKey = cfg.ParentKey
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signingKey)
	if err != nil {
		return nil, nil, fmt.Errorf("tls: create certificate: %w", err)
	}

	var certBuf bytes.Buffer
	if err := pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		return nil, nil, fmt.Errorf("tls: encode certificate pem: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil, nil, fmt.Errorf("tls: marshal pkcs8 private key: %w", err)
	}

	var keyBuf bytes.Buffer
	if err := pem.Encode(&keyBuf, &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}); err != nil {
		return nil, nil, fmt.Errorf("tls: encode private key pem: %w", err)
	}

	return certBuf.Bytes(), keyBuf.Bytes(), nil
}

// NewSelfSignedCert generates and loads a non-P256 tls.Certificate with Leaf populated.
func NewSelfSignedCert(opts ...CertOption) (tls.Certificate, error) {
	certPEM, keyPEM, err := NewCertAndKeyBytes(opts...)
	if err != nil {
		return tls.Certificate{}, err
	}
	return LoadKeyPair(certPEM, keyPEM)
}

// LoadKeyPair parses a PEM certificate and private key, populates Leaf, and
// fails closed if the certificate or private key uses NIST P-256.
func LoadKeyPair(certPEM, keyPEM []byte) (tls.Certificate, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tls: load key pair: %w", err)
	}
	if cert.Leaf == nil {
		cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("tls: parse leaf certificate: %w", err)
		}
	}
	if err := VerifyNoP256(cert.Leaf); err != nil {
		return tls.Certificate{}, err
	}
	if err := VerifyNoP256Key(cert.PrivateKey); err != nil {
		return tls.Certificate{}, err
	}
	return cert, nil
}
