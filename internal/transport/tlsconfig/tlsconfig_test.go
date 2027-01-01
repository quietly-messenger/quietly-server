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

// A recording of the traffic must not become readable once there are quantum
// computers, and older protocol versions are refused.
func TestHybridKeyExchange(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	cert, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, b := range map[string]*pem.Block{"cert": {Type: "CERTIFICATE", Bytes: cert}, "key": {Type: "PRIVATE KEY", Bytes: der}} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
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
