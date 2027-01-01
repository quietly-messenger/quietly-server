package httpapi

import (
	"net/http"
	"net/netip"
	"testing"
)

func TestClientIP(t *testing.T) {
	a := &API{opts: Options{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("127.0.0.1/32")}}}
	for _, tc := range []struct {
		peer string
		xff  []string
		want string
	}{
		{"203.0.113.9:1", nil, "203.0.113.9"},
		{"203.0.113.9:1", []string{"1.1.1.1"}, "203.0.113.9"}, // not a proxy
		{"127.0.0.1:1", []string{"198.51.100.7"}, "198.51.100.7"},
		{"[::ffff:127.0.0.1]:1", []string{"198.51.100.7"}, "198.51.100.7"},
		{"127.0.0.1:1", []string{"6.6.6.6, 198.51.100.7, 10.0.0.3"}, "198.51.100.7"}, // the left part is the client's own
		{"127.0.0.1:1", []string{"6.6.6.6", "198.51.100.7"}, "198.51.100.7"},         // two header lines
		{"127.0.0.1:1", []string{"198.51.100.7, junk"}, "127.0.0.1"},
		{"127.0.0.1:1", nil, "127.0.0.1"},
		{"127.0.0.1:1", []string{"::ffff:198.51.100.7"}, "198.51.100.7"},
	} {
		r := &http.Request{RemoteAddr: tc.peer, Header: http.Header{"X-Forwarded-For": tc.xff}}
		if got := a.clientIP(r); got != tc.want {
			t.Errorf("%s %v: got %s, want %s", tc.peer, tc.xff, got, tc.want)
		}
	}
	r := &http.Request{RemoteAddr: "[2001:db8:1:2:3:4:5:6]:1"}
	if got := a.sourceKey(r); got != "2001:db8:1:2::/64" {
		t.Errorf("IPv6 key: %s", got)
	}
}
