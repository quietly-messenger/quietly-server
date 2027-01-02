package tlsconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeCert stores a new self-signed certificate and its key in dir.
func writeCert(t *testing.T, dir string, serial int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	cert, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]*pem.Block{"cert": {Type: "CERTIFICATE", Bytes: cert}, "key": {Type: "PRIVATE KEY", Bytes: der}} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A recording of the traffic must not become readable once there are quantum
// computers, and older protocol versions are refused.
func TestHybridKeyExchange(t *testing.T) {
	dir := t.TempDir()
	writeCert(t, dir, 1)
	t.Setenv("TLS_CERT_FILE", filepath.Join(dir, "cert"))
	t.Setenv("TLS_KEY_FILE", filepath.Join(dir, "key"))
	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	dial := func(c *tls.Config) (*tls.ConnectionState, error) {
		a, b := net.Pipe()
		defer func() { _ = a.Close(); _ = b.Close() }()
		go func() { _ = tls.Server(b, cfg).HandshakeContext(context.Background()) }()
		c.InsecureSkipVerify = true //nolint:gosec // only the key exchange matters here
		conn := tls.Client(a, c)
		err := conn.HandshakeContext(context.Background())
		st := conn.ConnectionState()
		return &st, err
	}
	st, err := dial(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	if err != nil || st.CurveID != tls.X25519MLKEM768 {
		t.Errorf("X25519MLKEM768: %v, curve %v", err, st.CurveID)
	}
	if _, err := dial(&tls.Config{MaxVersion: tls.VersionTLS12}); err == nil {
		t.Error("TLS 1.2 accepted")
	}
}

// A renewed certificate is used without a restart, and a broken one is not.
func TestRenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	writeCert(t, dir, 1)
	r := &reloader{certFile: filepath.Join(dir, "cert"), keyFile: filepath.Join(dir, "key")}
	serial := func() int64 {
		t.Helper()
		c, err := r.get(nil)
		if err != nil {
			t.Fatal(err)
		}
		x, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return x.SerialNumber.Int64()
	}
	later := func(minutes int) { // the files get a new time, and the minute passes
		at := time.Now().Add(time.Duration(minutes) * time.Minute)
		if err := os.Chtimes(r.certFile, at, at); err != nil {
			t.Fatal(err)
		}
		r.checked = time.Time{}
	}
	if serial() != 1 {
		t.Fatal("wrong certificate")
	}
	writeCert(t, dir, 2)
	later(1)
	if serial() != 2 {
		t.Error("the renewed certificate is not used")
	}
	if err := os.WriteFile(r.certFile, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	later(2)
	if serial() != 2 {
		t.Error("a broken file replaced the certificate")
	}
	writeCert(t, dir, 3)
	later(3)
	if serial() != 3 {
		t.Error("no recovery after a broken file")
	}
}
