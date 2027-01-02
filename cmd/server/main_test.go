package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// What net/http logs about failed connections says nothing about who it was.
func TestLogHasNoAddresses(t *testing.T) {
	var out bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)
	for _, line := range []string{
		"http: TLS handshake error from 198.51.100.7:51234: EOF\n",
		"http: TLS handshake error from [2001:db8::7]:51234: read tcp 10.0.0.2:8080->[2001:db8::7]:51234: reset\n",
		"http: panic serving [fe80::7%eth0]:51234: x\n",
	} {
		if n, err := (noAddresses{}).Write([]byte(line)); n != len(line) || err != nil {
			t.Errorf("wrote %d, %v", n, err)
		}
	}
	if s := out.String(); strings.Contains(s, "51234") || strings.Contains(s, "db8") || strings.Contains(s, "51.100") || strings.Contains(s, "fe80") {
		t.Errorf("an address is in the log:\n%s", s)
	}
	if strings.Count(out.String(), "a client") != 5 {
		t.Errorf("log:\n%s", out.String())
	}
}
