// Copyright (c) 2026, Hanzo AI. All rights reserved.
// See the file LICENSE for licensing terms.

// Package tls provides post-quantum-first, zero-P256 TLS 1.3 configuration,
// certificate policy enforcement, non-P256 certificate generation, and
// Trusty CA issuance interfaces for Hanzo services.
package tls

import (
	"crypto/tls"
	"crypto/x509"
)

// StrictPQCurves returns the strict post-quantum hybrid key exchange groups
// for internal mTLS and service-to-service traffic. It never includes P-256.
func StrictPQCurves() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP384r1MLKEM1024,
	}
}

// PublicEdgeCurves returns the post-quantum-first key exchange groups for
// public edge endpoints that require fallback compatibility with classical
// browsers. It leads with PQ hybrids and never includes P-256.
func PublicEdgeCurves() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.X25519,
		tls.CurveP384,
	}
}

// ConfigOption customizes a *tls.Config built by ServerConfig or ClientConfig.
type ConfigOption func(*tls.Config)

// WithPublicEdge selects PublicEdgeCurves instead of StrictPQCurves for
// public-facing endpoints that must retain classical browser fallback.
func WithPublicEdge() ConfigOption {
	return func(c *tls.Config) {
		c.CurvePreferences = PublicEdgeCurves()
	}
}

// WithStrictPQ explicitly selects StrictPQCurves (X25519MLKEM768 and
// SecP384r1MLKEM1024 only).
func WithStrictPQ() ConfigOption {
	return func(c *tls.Config) {
		c.CurvePreferences = StrictPQCurves()
	}
}

// WithCertificates attaches one or more TLS certificates to the config.
func WithCertificates(certs ...tls.Certificate) ConfigOption {
	return func(c *tls.Config) {
		c.Certificates = append(c.Certificates, certs...)
	}
}

// WithNextProtos configures ALPN protocols (e.g. "h2", "http/1.1").
func WithNextProtos(protos ...string) ConfigOption {
	return func(c *tls.Config) {
		c.NextProtos = append([]string(nil), protos...)
	}
}

// WithRootCAs sets the root CA pool used by clients to verify servers.
func WithRootCAs(pool *x509.CertPool) ConfigOption {
	return func(c *tls.Config) {
		c.RootCAs = pool
	}
}

// WithClientCAs sets the client CA pool used by servers for mTLS.
func WithClientCAs(pool *x509.CertPool) ConfigOption {
	return func(c *tls.Config) {
		c.ClientCAs = pool
	}
}

// WithClientAuth configures client certificate authentication on a server.
func WithClientAuth(auth tls.ClientAuthType) ConfigOption {
	return func(c *tls.Config) {
		c.ClientAuth = auth
	}
}

// WithRequireClientCert enables strict mutual TLS (RequireAndVerifyClientCert).
func WithRequireClientCert() ConfigOption {
	return WithClientAuth(tls.RequireAndVerifyClientCert)
}

// WithServerName sets the expected SNI / certificate hostname on a client config.
func WithServerName(name string) ConfigOption {
	return func(c *tls.Config) {
		c.ServerName = name
	}
}

// ServerConfig returns a hardened TLS 1.3 server configuration using
// StrictPQCurves by default and fail-closed zero-P256 peer verification.
func ServerConfig(opts ...ConfigOption) *tls.Config {
	cfg := &tls.Config{
		MinVersion:            tls.VersionTLS13,
		CurvePreferences:      StrictPQCurves(),
		NextProtos:            []string{"h2", "http/1.1"},
		VerifyPeerCertificate: VerifyPeerChainNoP256,
		VerifyConnection:      verifyConnectionNoP256,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	enforceHardenedInvariants(cfg)
	return cfg
}

// ClientConfig returns a hardened TLS 1.3 client configuration using
// StrictPQCurves by default and fail-closed zero-P256 peer verification.
func ClientConfig(opts ...ConfigOption) *tls.Config {
	cfg := &tls.Config{
		MinVersion:            tls.VersionTLS13,
		CurvePreferences:      StrictPQCurves(),
		NextProtos:            []string{"h2", "http/1.1"},
		VerifyPeerCertificate: VerifyPeerChainNoP256,
		VerifyConnection:      verifyConnectionNoP256,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	enforceHardenedInvariants(cfg)
	return cfg
}

// enforceHardenedInvariants guarantees TLS 1.3 minimum and strips any P-256
// curve entries even if a caller supplied custom options.
func enforceHardenedInvariants(cfg *tls.Config) {
	if cfg.MinVersion < tls.VersionTLS13 {
		cfg.MinVersion = tls.VersionTLS13
	}
	filtered := make([]tls.CurveID, 0, len(cfg.CurvePreferences))
	for _, curve := range cfg.CurvePreferences {
		if VerifyCurveNoP256(curve) == nil {
			filtered = append(filtered, curve)
		}
	}
	if len(filtered) == 0 {
		filtered = StrictPQCurves()
	}
	cfg.CurvePreferences = filtered
	if cfg.VerifyPeerCertificate == nil {
		cfg.VerifyPeerCertificate = VerifyPeerChainNoP256
	}
	if cfg.VerifyConnection == nil {
		cfg.VerifyConnection = verifyConnectionNoP256
	}
}

func verifyConnectionNoP256(cs tls.ConnectionState) error {
	if err := VerifyCurveNoP256(cs.CurveID); err != nil {
		return err
	}
	for _, cert := range cs.PeerCertificates {
		if err := VerifyNoP256(cert); err != nil {
			return err
		}
	}
	for _, chain := range cs.VerifiedChains {
		for _, cert := range chain {
			if err := VerifyNoP256(cert); err != nil {
				return err
			}
		}
	}
	return nil
}
