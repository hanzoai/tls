// Copyright (c) 2026, Hanzo AI. All rights reserved.
// See the file LICENSE for licensing terms.

package tls

import (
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
	"math/big"
	"net"
	"testing"
	"time"
)

func TestCurveProfilesZeroP256(t *testing.T) {
	strict := StrictPQCurves()
	if len(strict) != 2 || strict[0] != tls.X25519MLKEM768 || strict[1] != tls.SecP384r1MLKEM1024 {
		t.Fatalf("unexpected StrictPQCurves: %v", strict)
	}
	for _, c := range strict {
		if err := VerifyCurveNoP256(c); err != nil {
			t.Fatalf("StrictPQCurves contains forbidden curve %v: %v", c, err)
		}
	}

	edge := PublicEdgeCurves()
	if len(edge) != 4 || edge[0] != tls.X25519MLKEM768 || edge[1] != tls.SecP384r1MLKEM1024 ||
		edge[2] != tls.X25519 || edge[3] != tls.CurveP384 {
		t.Fatalf("unexpected PublicEdgeCurves: %v", edge)
	}
	for _, c := range edge {
		if err := VerifyCurveNoP256(c); err != nil {
			t.Fatalf("PublicEdgeCurves contains forbidden curve %v: %v", c, err)
		}
	}

	// Verify callers cannot mutate package defaults.
	strict[0] = tls.CurveP256
	if StrictPQCurves()[0] != tls.X25519MLKEM768 {
		t.Fatal("StrictPQCurves returned mutable shared backing array")
	}
}

func TestConfigInvariantsStripP256AndEnforceTLS13(t *testing.T) {
	badOpt := func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS12
		c.CurvePreferences = []tls.CurveID{tls.CurveP256, tls.SecP256r1MLKEM768}
		c.VerifyPeerCertificate = nil
	}

	srv := ServerConfig(badOpt)
	if srv.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 min version, got %x", srv.MinVersion)
	}
	if len(srv.CurvePreferences) == 0 || srv.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("expected fallback to StrictPQCurves, got %v", srv.CurvePreferences)
	}
	if srv.VerifyPeerCertificate == nil {
		t.Fatal("expected VerifyPeerCertificate to remain enforced")
	}

	cli := ClientConfig(WithPublicEdge())
	if cli.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 min version, got %x", cli.MinVersion)
	}
	for _, c := range cli.CurvePreferences {
		if c == tls.CurveP256 {
			t.Fatal("ClientConfig(WithPublicEdge()) must never include CurveP256")
		}
	}
}

func makeP256TestCert(t *testing.T, isCA bool, parent *x509.Certificate, parentKey crypto.Signer) (tls.Certificate, *x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p256 key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "p256-test.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	signerCert := tmpl
	var signerKey crypto.Signer = key
	if parent != nil && parentKey != nil {
		signerCert = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatalf("create p256 cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse p256 cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal p256 key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load raw p256 keypair: %v", err)
	}
	tlsCert.Leaf = parsed
	return tlsCert, parsed, key, certPEM
}

func TestVerifyNoP256Policy(t *testing.T) {
	edCert, err := NewSelfSignedCert(WithCommonName("ed25519.local"))
	if err != nil {
		t.Fatalf("NewSelfSignedCert(ed25519): %v", err)
	}
	if _, ok := edCert.Leaf.PublicKey.(ed25519.PublicKey); !ok {
		t.Fatalf("expected default key algorithm Ed25519, got %T", edCert.Leaf.PublicKey)
	}
	if err := VerifyNoP256(edCert.Leaf); err != nil {
		t.Fatalf("Ed25519 cert rejected unexpectedly: %v", err)
	}

	p384Cert, err := NewSelfSignedCert(WithCommonName("p384.local"), WithKeyAlgorithm(KeyP384))
	if err != nil {
		t.Fatalf("NewSelfSignedCert(p384): %v", err)
	}
	if err := VerifyNoP256(p384Cert.Leaf); err != nil {
		t.Fatalf("P-384 cert rejected unexpectedly: %v", err)
	}

	// PQ algorithms require Trusty CA Authority.
	if _, _, err := NewCertAndKeyBytes(WithKeyAlgorithm(KeyMLDSA65)); !errors.Is(err, ErrAuthorityRequired) {
		t.Fatalf("expected ErrAuthorityRequired for ML-DSA-65, got %v", err)
	}

	// Nil and empty inputs fail closed.
	if err := VerifyNoP256(nil); !errors.Is(err, ErrNilCertificate) {
		t.Fatalf("expected ErrNilCertificate, got %v", err)
	}
	if err := VerifyPeerChainNoP256(nil, nil); !errors.Is(err, ErrNoPeerCertificates) {
		t.Fatalf("expected ErrNoPeerCertificates, got %v", err)
	}

	// P-256 leaf and key must be rejected everywhere.
	p256TLS, p256X509, p256Key, p256CertPEM := makeP256TestCert(t, true, nil, nil)
	if err := VerifyNoP256(p256X509); !errors.Is(err, ErrP256Forbidden) {
		t.Fatalf("expected ErrP256Forbidden for P-256 cert, got %v", err)
	}
	if err := VerifyNoP256Key(p256Key); !errors.Is(err, ErrP256Forbidden) {
		t.Fatalf("expected ErrP256Forbidden for P-256 private key, got %v", err)
	}
	if err := VerifyPeerChainNoP256(p256TLS.Certificate, nil); !errors.Is(err, ErrP256Forbidden) {
		t.Fatalf("expected ErrP256Forbidden for P-256 peer chain, got %v", err)
	}

	keyDER, _ := x509.MarshalPKCS8PrivateKey(p256Key)
	p256KeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if _, err := LoadKeyPair(p256CertPEM, p256KeyPEM); !errors.Is(err, ErrP256Forbidden) {
		t.Fatalf("LoadKeyPair must reject P-256 keypair, got %v", err)
	}

	// Ed25519 leaf signed by a P-256 CA must be rejected by both VerifyNoP256 and VerifyPeerChainNoP256.
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "ed-under-p256.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, p256X509, edPub, p256Key)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyNoP256(leafCert); !errors.Is(err, ErrP256Forbidden) {
		t.Fatalf("expected ErrP256Forbidden for cert signed by P-256 CA, got %v", err)
	}
	if err := VerifyPeerChainNoP256([][]byte{leafDER}, [][]*x509.Certificate{{leafCert, p256X509}}); !errors.Is(err, ErrP256Forbidden) {
		t.Fatalf("expected ErrP256Forbidden for verified chain containing P-256 root, got %v", err)
	}
}

func TestLoopbackPQHandshakesAndP256Rejection(t *testing.T) {
	// Generate non-P256 Ed25519 CA + server + client certificates.
	caCertPEM, caKeyPEM, err := NewCertAndKeyBytes(
		WithCommonName("hanzo-test-ca"),
		WithIsCA(),
		WithKeyAlgorithm(KeyEd25519),
	)
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caTLS, err := LoadKeyPair(caCertPEM, caKeyPEM)
	if err != nil {
		t.Fatalf("load CA: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caCertPEM)

	srvCertPEM, srvKeyPEM, err := NewCertAndKeyBytes(
		WithCommonName("localhost"),
		WithDNSNames("localhost"),
		WithIPAddresses(net.ParseIP("127.0.0.1")),
		WithParent(caTLS.Leaf, caTLS.PrivateKey.(crypto.Signer)),
	)
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}
	srvTLS, err := LoadKeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("load server cert: %v", err)
	}

	cliCertPEM, cliKeyPEM, err := NewCertAndKeyBytes(
		WithCommonName("client.hanzo.local"),
		WithKeyAlgorithm(KeyP384),
		WithParent(caTLS.Leaf, caTLS.PrivateKey.(crypto.Signer)),
	)
	if err != nil {
		t.Fatalf("generate client cert: %v", err)
	}
	cliTLS, err := LoadKeyPair(cliCertPEM, cliKeyPEM)
	if err != nil {
		t.Fatalf("load client cert: %v", err)
	}

	// Start strict PQ mTLS server.
	srvCfg := ServerConfig(
		WithCertificates(srvTLS),
		WithClientCAs(caPool),
		WithRequireClientCert(),
	)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	// 1. Default strict PQ mTLS handshake negotiates TLS 1.3 + X25519MLKEM768.
	cliCfg := ClientConfig(
		WithCertificates(cliTLS),
		WithRootCAs(caPool),
		WithServerName("localhost"),
	)
	conn, err := tls.Dial("tcp", ln.Addr().String(), cliCfg)
	if err != nil {
		t.Fatalf("strict PQ mTLS dial failed: %v", err)
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got %x", state.Version)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("expected X25519MLKEM768, got %s", state.CurveID)
	}

	// 2. SecP384r1MLKEM1024 handshake also succeeds on strict PQ server.
	sec384Cfg := ClientConfig(
		WithCertificates(cliTLS),
		WithRootCAs(caPool),
		WithServerName("localhost"),
		func(c *tls.Config) {
			c.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}
		},
	)
	conn2, err := tls.Dial("tcp", ln.Addr().String(), sec384Cfg)
	if err != nil {
		t.Fatalf("SecP384r1MLKEM1024 dial failed: %v", err)
	}
	state2 := conn2.ConnectionState()
	_ = conn2.Close()
	if state2.CurveID != tls.SecP384r1MLKEM1024 {
		t.Fatalf("expected SecP384r1MLKEM1024, got %s", state2.CurveID)
	}

	// 3. P-256-only client key exchange is rejected.
	rawP256CurveClient := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cliTLS},
		RootCAs:          caPool,
		ServerName:       "localhost",
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
	if c, dialErr := tls.Dial("tcp", ln.Addr().String(), rawP256CurveClient); dialErr == nil {
		_ = c.Close()
		t.Fatal("expected strict PQ server to reject P-256-only key exchange")
	}

	// 4. ClientConfig rejects a server presenting a P-256 certificate even if trusted in RootCAs.
	p256SrvTLS, _, _, p256SrvPEM := makeP256TestCert(t, true, nil, nil)
	p256Pool := x509.NewCertPool()
	p256Pool.AppendCertsFromPEM(p256SrvPEM)

	rawP256Server, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{p256SrvTLS},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	if err != nil {
		t.Fatalf("listen p256 server: %v", err)
	}
	t.Cleanup(func() { _ = rawP256Server.Close() })
	go func() {
		for {
			c, aErr := rawP256Server.Accept()
			if aErr != nil {
				return
			}
			go func(cc net.Conn) {
				defer func() { _ = cc.Close() }()
				_ = cc.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	hardenedCli := ClientConfig(
		WithRootCAs(p256Pool),
		WithServerName("localhost"),
	)
	if c, dialErr := tls.Dial("tcp", rawP256Server.Addr().String(), hardenedCli); dialErr == nil {
		_ = c.Close()
		t.Fatal("expected ClientConfig to reject server presenting a P-256 certificate")
	} else if !errors.Is(dialErr, ErrP256Forbidden) {
		t.Fatalf("expected ErrP256Forbidden, got %v", dialErr)
	}

	// 5. ServerConfig mTLS rejects a client presenting a P-256 certificate even if trusted in ClientCAs.
	mtlsP256Pool := x509.NewCertPool()
	mtlsP256Pool.AppendCertsFromPEM(p256SrvPEM)
	mtlsSrvCfg := ServerConfig(
		WithCertificates(srvTLS),
		WithClientCAs(mtlsP256Pool),
		WithRequireClientCert(),
	)
	mtlsLn, err := tls.Listen("tcp", "127.0.0.1:0", mtlsSrvCfg)
	if err != nil {
		t.Fatalf("listen mtls server: %v", err)
	}
	t.Cleanup(func() { _ = mtlsLn.Close() })
	srvErrCh := make(chan error, 1)
	go func() {
		c, aErr := mtlsLn.Accept()
		if aErr != nil {
			srvErrCh <- aErr
			return
		}
		defer func() { _ = c.Close() }()
		srvErrCh <- c.(*tls.Conn).Handshake()
	}()

	p256ClientCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{p256SrvTLS},
		RootCAs:          caPool,
		ServerName:       "localhost",
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	if c, dErr := tls.Dial("tcp", mtlsLn.Addr().String(), p256ClientCfg); dErr == nil {
		// In TLS 1.3, server post-handshake client-cert alert arrives on Read.
		_, _ = c.Read(make([]byte, 1))
		_ = c.Close()
	}
	if srvErr := <-srvErrCh; !errors.Is(srvErr, ErrP256Forbidden) {
		t.Fatalf("expected mTLS server to reject P-256 client cert with ErrP256Forbidden, got %v", srvErr)
	}
}

type mockAuthority struct{}

func (mockAuthority) Issue(_ context.Context, req IssueRequest) (*IssuedCertificate, error) {
	return &IssuedCertificate{
		Algorithm: req.Algorithm,
		Serial:    "01",
		NotAfter:  time.Now().Add(req.TTL),
	}, nil
}

func (mockAuthority) RootBundle(_ context.Context) ([]byte, error) {
	return []byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"), nil
}

func TestAuthorityInterface(t *testing.T) {
	var auth Authority = mockAuthority{}
	issued, err := auth.Issue(context.Background(), IssueRequest{
		CommonName: "workload.hanzo.internal",
		Algorithm:  KeyMLDSA65,
		TTL:        24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Authority.Issue: %v", err)
	}
	if issued.Algorithm != KeyMLDSA65 {
		t.Fatalf("expected ML-DSA-65, got %s", issued.Algorithm)
	}
}
