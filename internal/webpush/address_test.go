package webpush

import (
	"strings"
	"testing"
)

// TestValidateEndpoint pins the F-09 guard and its dev-only relaxation
// (PUSH_ALLOW_INSECURE_DEV, TASK-004 R2). Without the flag the accepted set
// must stay exactly as strict as before the flag existed; with it, http and
// loopback/private targets become usable — but the metadata/link-local range
// stays blocked.
func TestValidateEndpoint(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		allowDev bool
		wantErr  bool
	}{
		// https to public hosts: always accepted, flag or not.
		{name: "https public host default", endpoint: "https://push.example/topic"},
		{name: "https public host dev", endpoint: "https://push.example/topic", allowDev: true},
		{name: "https public ip default", endpoint: "https://93.184.216.34/topic"},
		{name: "https public ip dev", endpoint: "https://93.184.216.34/topic", allowDev: true},

		// http and private/loopback targets: only with the dev flag.
		{name: "http public host default", endpoint: "http://push.example/topic", wantErr: true},
		{name: "http public host dev", endpoint: "http://push.example/topic", allowDev: true},
		{name: "http private ip default", endpoint: "http://10.0.2.2:8080/up", wantErr: true},
		{name: "http private ip dev", endpoint: "http://10.0.2.2:8080/up", allowDev: true},
		{name: "http loopback host default", endpoint: "http://localhost:8080/up", wantErr: true},
		{name: "http loopback host dev", endpoint: "http://localhost:8080/up", allowDev: true},
		{name: "http loopback ip default", endpoint: "http://127.0.0.1:8080/up", wantErr: true},
		{name: "http loopback ip dev", endpoint: "http://127.0.0.1:8080/up", allowDev: true},
		{name: "http ipv6 loopback dev", endpoint: "http://[::1]:8080/up", allowDev: true},
		{name: "https private ip default", endpoint: "https://192.168.1.10/topic", wantErr: true},
		{name: "https private ip dev", endpoint: "https://192.168.1.10/topic", allowDev: true},
		{name: "http hostname dev", endpoint: "http://ntfy.local:8080/up", allowDev: true},
		{name: "http hostname default", endpoint: "http://ntfy.local:8080/up", wantErr: true},

		// Rejected in both modes: shape errors and dangerous address ranges.
		{name: "non-http scheme", endpoint: "ftp://push.example/topic", wantErr: true},
		{name: "non-http scheme dev", endpoint: "ftp://push.example/topic", allowDev: true, wantErr: true},
		{name: "userinfo", endpoint: "https://user:pass@push.example/topic", wantErr: true},
		{name: "userinfo dev", endpoint: "http://user:pass@10.0.2.2:8080/up", allowDev: true, wantErr: true},
		{name: "fragment", endpoint: "https://push.example/topic#frag", wantErr: true},
		{name: "fragment dev", endpoint: "http://10.0.2.2:8080/up#frag", allowDev: true, wantErr: true},
		{name: "empty host", endpoint: "https://", wantErr: true},
		{name: "empty hostname with port dev", endpoint: "http://:8080/up", allowDev: true, wantErr: true},
		{name: "metadata ip dev", endpoint: "http://169.254.169.254/latest/meta-data", allowDev: true, wantErr: true},
		{name: "link-local ipv6 dev", endpoint: "http://[fe80::1]:8080/up", allowDev: true, wantErr: true},
		{name: "unspecified ip dev", endpoint: "http://0.0.0.0:8080/up", allowDev: true, wantErr: true},
		{name: "too long", endpoint: "https://push.example/" + strings.Repeat("a", maxEndpointLen), wantErr: true},
		{name: "too long dev", endpoint: "http://10.0.2.2/" + strings.Repeat("a", maxEndpointLen), allowDev: true, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateEndpoint(tt.endpoint, tt.allowDev)
			if tt.wantErr && err == nil {
				t.Fatalf("ValidateEndpoint(%q, dev=%v) = nil, want error", tt.endpoint, tt.allowDev)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("ValidateEndpoint(%q, dev=%v) = %v, want nil", tt.endpoint, tt.allowDev, err)
			}
		})
	}
}

// TestValidateEndpointRejectsEmbeddedAndReservedRanges is the regression test
// for audit L2.
func TestValidateEndpointRejectsEmbeddedAndReservedRanges(t *testing.T) {
	for _, host := range []string{
		"[64:ff9b::a9fe:a9fe]", // NAT64 -> 169.254.169.254
		"[64:ff9b::7f00:1]",    // NAT64 -> 127.0.0.1
		"[2002:a9fe:a9fe::1]",  // 6to4 embedding 169.254.169.254
		"[2001::1]",            // Teredo
		"[fec0::1]",            // site-local
		"[::7f00:1]",           // IPv4-compatible
		"[::ffff:0:7f00:1]",    // IPv4-translated
		"[3fff::1]",
		"[5f00::1]",
		"192.88.99.1",
		"0.1.2.3",
		"198.18.0.1",
		"240.0.0.1",
		"255.255.255.255",
	} {
		if err := ValidateEndpoint("https://"+host+"/push", false); err == nil {
			t.Errorf("endpoint host %s accepted", host)
		}
	}
	if err := ValidateEndpoint("https://[2606:4700::1111]/push", false); err != nil {
		t.Errorf("public IPv6 endpoint rejected: %v", err)
	}
}
