package webpush

import (
	"net/url"
	"testing"
)

// Push providers compare the audience with their own origin as browsers write it.
func TestOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://PUSH.example:443/x?y": "https://push.example",
		"https://push.example:8443/x":  "https://push.example:8443",
		"http://localhost:80/x":        "http://localhost",
		"https://push.example:80/":     "https://push.example:80",
	} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := origin(u); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
