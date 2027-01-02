// Package tlsconfig loads the optional TLS settings shared by the Quietly
// binaries. PROTOCOL.md §1 requires TLS 1.3 on every client-facing connection;
// a deployment either sets TLS_CERT_FILE/TLS_KEY_FILE or terminates TLS in a
// reverse proxy in front of the process (documented in the README).
package tlsconfig

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"os"
	"sync"
	"time"
)

// FromEnv builds a TLS config from TLS_CERT_FILE and TLS_KEY_FILE. It returns
// (nil, nil) when neither is set.
func FromEnv() (*tls.Config, error) {
	certFile := os.Getenv("TLS_CERT_FILE")
	keyFile := os.Getenv("TLS_KEY_FILE")
	if certFile == "" && keyFile == "" {
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, errors.New("TLS_CERT_FILE and TLS_KEY_FILE must be set together")
	}
	r := &reloader{certFile: certFile, keyFile: keyFile}
	if _, err := r.get(nil); err != nil {
		return nil, err
	}
	return &tls.Config{GetCertificate: r.get, MinVersion: tls.VersionTLS13}, nil
}

// checkEvery is how often the certificate files are looked at.
const checkEvery = time.Minute

// reloader serves the certificate and notices when it was renewed.
type reloader struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	changed time.Time // of the certificate file
	checked time.Time
}

func (r *reloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert != nil && time.Since(r.checked) < checkEvery {
		return r.cert, nil
	}
	r.checked = time.Now()
	st, err := os.Stat(r.certFile)
	if err == nil && r.cert != nil && st.ModTime().Equal(r.changed) {
		return r.cert, nil
	}
	if err == nil {
		var cert tls.Certificate
		if cert, err = tls.LoadX509KeyPair(r.certFile, r.keyFile); err == nil {
			r.cert, r.changed = &cert, st.ModTime()
			return r.cert, nil
		}
	}
	if r.cert == nil {
		return nil, err
	}
	// Perhaps in the middle of a renewal. The old one still works.
	slog.Warn("reload the TLS certificate", "error", err)
	return r.cert, nil
}
