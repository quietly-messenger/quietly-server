package webpush

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// maxEndpointLen bounds stored push URLs.
const maxEndpointLen = 2048

// ValidateEndpoint rejects endpoints that would turn the server into an SSRF
// probe (audit F-09): only https URLs to public hosts are accepted.
//
// allowInsecureDev (PUSH_ALLOW_INSECURE_DEV=true) relaxes this for local
// development: http URLs and loopback/private hosts are accepted so a local
// UnifiedPush distributor can be exercised end to end. The length bound, URL
// shape, userinfo/fragment ban, and the link-local/metadata address ban still
// apply.
func ValidateEndpoint(raw string, allowInsecureDev bool) error {
	if len(raw) > maxEndpointLen {
		return errors.New("push endpoint too long")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid push endpoint")
	}
	if u.Scheme != "https" && (!allowInsecureDev || u.Scheme != "http") {
		return errors.New("push endpoint must use https")
	}
	if u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("invalid push endpoint")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("invalid push endpoint")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		if !allowInsecureDev {
			return errors.New("push endpoint host not allowed")
		}
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && !isAllowedPushIP(ip, allowInsecureDev) {
		return errors.New("push endpoint host not allowed")
	}
	return nil
}

// isAllowedPushIP reports whether ip may be used as a push target. Public
// addresses always may; with allowInsecureDev, loopback and RFC 1918 private
// addresses too. Link-local addresses — including the cloud metadata range
// 169.254.0.0/16 — stay blocked even then: "development only" must not become
// a metadata-exfiltration hole on a developer's cloud box.
func isAllowedPushIP(ip net.IP, allowInsecureDev bool) bool {
	if isPublicIP(ip) {
		return true
	}
	return allowInsecureDev && (ip.IsLoopback() || ip.IsPrivate())
}

// nonPublicPrefixes are special-purpose ranges (IANA IPv4/IPv6 special-purpose
// registries) that the net.IP predicates below do not cover. Audit L2: the
// NAT64 and 6to4/Teredo prefixes embed an IPv4 address, so without them an
// endpoint such as [64:ff9b::a9fe:a9fe] reaches 169.254.169.254 through a
// NAT64 gateway on IPv6-only hosts.
var nonPublicPrefixes = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{
		"0.0.0.0/8",       // "this network"
		"100.64.0.0/10",   // CGNAT
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"240.0.0.0/4",     // reserved, incl. 255.255.255.255
		"64:ff9b::/96",    // NAT64 well-known prefix
		"64:ff9b:1::/48",  // NAT64 local-use prefix
		"100::/64",        // discard-only
		"2001::/32",       // Teredo (embeds IPv4)
		"2001:db8::/32",   // documentation
		"2002::/16",       // 6to4 (embeds IPv4)
		"fec0::/10",       // deprecated site-local
		"192.88.99.0/24",  // 6to4 relay anycast
		"3fff::/20",       // documentation
	} {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}()

// isPublicIP reports whether ip is a global unicast address. It rejects
// loopback, private, link-local, multicast, unspecified, CGNAT and the other
// special-purpose ranges above — including cloud metadata addresses such as
// 169.254.169.254, directly or through an IPv4-embedding IPv6 prefix.
func isPublicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsInterfaceLocalMulticast() {
		return false
	}
	if ip.To4() == nil && ip[0]>>5 != 1 {
		return false // outside 2000::/3 nothing is public today
	}
	for _, n := range nonPublicPrefixes {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// NewClient returns an HTTP client for push delivery. The dialer refuses every
// non-public resolved address (covering DNS rebinding), and redirects are not
// followed, so an allowed endpoint cannot bounce the server at an internal
// target (audit F-09). allowInsecureDev mirrors ValidateEndpoint's dev mode:
// loopback/private destinations become dialable there (and only there).
func NewClient(timeout time.Duration, allowInsecureDev bool) *http.Client {
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return errors.New("invalid dial address")
			}
			ip := net.ParseIP(host)
			if ip == nil || !isAllowedPushIP(ip, allowInsecureDev) {
				return errors.New("push endpoint resolves to a non-public address")
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			MaxIdleConns:          50,
			MaxIdleConnsPerHost:   2,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: timeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("push endpoint redirect refused")
		},
	}
}
