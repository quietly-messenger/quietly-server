package settings

import (
	"strings"
	"testing"
)

func setenv(t *testing.T, env map[string]string) {
	t.Helper()
	base := map[string]string{
		"SERVER_ADDR": "0.0.0.0:8080", "DATABASE_URL": "postgresql://x", "SERVER_HOSTS": "chat.example.org",
		"ATTACHMENT_DIR": "/var/lib/quietly/attachments", "ATTACHMENT_TTL_DAYS": "", "MESSAGE_TTL_DAYS": "", "ATTACHMENT_TOTAL_MB": "",
		"LOG_LEVEL": "", "POW_DIFFICULTY": "", "TRUSTED_PROXIES": "", "V1_TEST_ROUTES": "", "PUSH_ALLOW_INSECURE_DEV": "", "MAX_DEVICES_PER_ACCOUNT": "",
	}
	for k, v := range env {
		base[k] = v
	}
	for k, v := range base {
		t.Setenv(k, v)
	}
}

func TestDefaultsAndHosts(t *testing.T) {
	setenv(t, map[string]string{"SERVER_HOSTS": " Chat.Example.org:443, localhost:8080 ,[::1]:8080", "TRUSTED_PROXIES": "10.1.2.3/8, 127.0.0.1"})
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.Hosts, " "); got != "chat.example.org localhost:8080 [::1]:8080" {
		t.Errorf("hosts: %s", got)
	}
	if s.TrustedProxies[0].String() != "10.0.0.0/8" || s.TrustedProxies[1].String() != "127.0.0.1/32" {
		t.Errorf("proxies: %v", s.TrustedProxies)
	}
	if s.PowBits != 20 || s.MaxDevices != 5 || s.V1TestRoutes {
		t.Errorf("defaults: %+v", s)
	}
}

func TestBadValuesStopTheStart(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"SERVER_ADDR":             {"SERVER_ADDR": "8080"},
		"DATABASE_URL":            {"DATABASE_URL": ""},
		"SERVER_HOSTS: not set":   {"SERVER_HOSTS": ""},
		"SERVER_HOSTS":            {"SERVER_HOSTS": "https://chat.example.org"},
		"POW_DIFFICULTY":          {"POW_DIFFICULTY": "27"},
		"MAX_DEVICES_PER_ACCOUNT": {"MAX_DEVICES_PER_ACCOUNT": "six"},
		"TRUSTED_PROXIES":         {"TRUSTED_PROXIES": "proxy"},
		"LOG_LEVEL":               {"LOG_LEVEL": "loud"},
		"ATTACHMENT_DIR":          {"ATTACHMENT_DIR": ""},
		"ATTACHMENT_TTL_DAYS":     {"ATTACHMENT_TTL_DAYS": "30"},
		"ATTACHMENT_TOTAL_MB":     {"ATTACHMENT_TOTAL_MB": "50"},
	} {
		setenv(t, env)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// v1 has known weaknesses and hands its tokens to anyone, and local push
// endpoints open the server's own network, so it must be impossible to offer
// either to the outside.
func TestTestSettingsOnlyOnLoopback(t *testing.T) {
	for addr, ok := range map[string]bool{
		"127.0.0.1:8080": true, "localhost:8080": true, "[::1]:8080": true,
		"0.0.0.0:8080": false, ":8080": false, "[::]:8080": false, "192.168.1.5:8080": false, "203.0.113.5:8080": false,
	} {
		setenv(t, map[string]string{"SERVER_ADDR": addr, "V1_TEST_ROUTES": "true"})
		if _, err := Load(); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
		setenv(t, map[string]string{"SERVER_ADDR": addr, "PUSH_ALLOW_INSECURE_DEV": "true"})
		if _, err := Load(); (err == nil) != ok {
			t.Errorf("local push on %s: %v", addr, err)
		}
	}
}
