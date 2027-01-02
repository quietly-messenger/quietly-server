// Package settings reads the server's configuration from the environment. A
// value that cannot be used stops the start: falling back to a default would
// leave the operator believing that the setting took effect.
package settings

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/pow"

	"github.com/quietly-messenger/quietly-server/internal/reqauth"
)

// Settings is the configuration of the home server.
type Settings struct {
	Addr        string // listen address, HOST:PORT
	DatabaseURL string
	LogLevel    slog.Level

	// Hosts are the names under which clients are set up with this server
	// (§14.1), normalized. The first one appears in invites.
	Hosts []string
	// TrustedProxies are the peers whose X-Forwarded-For header counts.
	TrustedProxies []netip.Prefix

	AuthSkew  time.Duration
	PowBits   int
	PowWindow time.Duration

	MaxDevices   int
	TokenOverlap time.Duration
	UsernameHold time.Duration

	MessageTTL       time.Duration
	DeliveryJitter   time.Duration // random hold before a message is visible
	IntroPowBits     int
	IntroPerHour     int
	IntroQueueMax    int
	ContactPerMinute int
	ContactQueueMax  int

	// AttachmentDir holds the encrypted attachments. Only one server process
	// may use it.
	AttachmentDir       string
	AttachmentTTL       time.Duration
	AttachmentUploadTTL time.Duration // for an upload that is never completed
	AttachmentDayBytes  int64         // received per recipient and day
	AttachmentLiveBytes int64         // stored at once per recipient
	AttachmentAddrBytes int64         // received per source address and day
	AttachmentAllBytes  int64         // stored by the whole server

	// JournalFile holds the changes of accounts since the last backups, or is ""
	// if there is no journal.
	JournalFile string
	JournalKeep time.Duration

	WSPing time.Duration
	WSIdle time.Duration

	WakePing time.Duration // on the wake socket
	WakeIdle time.Duration
	// WakeScan is how often the server looks for due wakes. Not a setting.
	WakeScan time.Duration
	// PushInsecureDev accepts push endpoints on plain HTTP and local addresses.
	// It works only on a loopback address.
	PushInsecureDev bool

	RequestsPerMinute int
	LookupsPerHour    int // each kind of first-contact lookup, per address
}

// reader collects every problem, so that an operator sees them all at once.
type reader struct{ errs []error }

func (r *reader) fail(name, format string, args ...any) {
	r.errs = append(r.errs, fmt.Errorf("%s: %s", name, fmt.Sprintf(format, args...)))
}

func (r *reader) required(name string) string {
	v := os.Getenv(name)
	if v == "" {
		r.fail(name, "not set")
	}
	return v
}

func (r *reader) number(name string, def, lo, hi int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		r.fail(name, "must be a number from %d to %d", lo, hi)
		return def
	}
	return n
}

// megabytes reads a size of at least lo.
func (r *reader) megabytes(name string, def, lo int) int64 {
	return int64(r.number(name, def, lo, 1<<30)) << 20
}

func (r *reader) flag(name string) bool {
	v := os.Getenv(name)
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		r.fail(name, "must be true or false")
	}
	return b
}

func list(name string) []string {
	var out []string
	for _, s := range strings.Split(os.Getenv(name), ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// PublicHost is the name of this server in invite links: the first one in
// SERVER_HOSTS, or "" if there is no valid one.
func PublicHost() string {
	r, s := &reader{}, &Settings{}
	r.hosts(s)
	if len(s.Hosts) == 0 {
		return ""
	}
	return s.Hosts[0]
}

// Load reads and checks the configuration.
func Load() (*Settings, error) {
	r := &reader{}
	s := &Settings{
		Addr:        r.required("SERVER_ADDR"),
		DatabaseURL: r.required("DATABASE_URL"),

		AuthSkew:  time.Duration(r.number("AUTH_SKEW_MS", 60_000, 1000, 600_000)) * time.Millisecond,
		PowBits:   r.number("POW_DIFFICULTY", 20, 1, pow.MaxDifficultyV2),
		PowWindow: time.Duration(r.number("POW_WINDOW_MS", 300_000, 10_000, 3_600_000)) * time.Millisecond,

		// The device list has room for five devices (§3.3).
		MaxDevices:   r.number("MAX_DEVICES_PER_ACCOUNT", 5, 1, 5),
		TokenOverlap: days(r.number("TOKEN_OVERLAP_DAYS", 7, 0, 90)),
		UsernameHold: days(r.number("USERNAME_HOLD_DAYS", 30, 0, 3650)),

		MessageTTL:       days(r.number("MESSAGE_TTL_DAYS", 30, 1, 365)),
		DeliveryJitter:   time.Duration(r.number("DELIVERY_JITTER_MS", 0, 0, 5000)) * time.Millisecond,
		IntroPowBits:     r.number("INTRO_POW_BITS", 18, 1, pow.MaxIntroDifficulty),
		IntroPerHour:     r.number("INTRO_PER_HOUR", 120, 1, 1_000_000),
		IntroQueueMax:    r.number("INTRO_QUEUE_MAX", 200, 1, 1_000_000),
		ContactPerMinute: r.number("CONTACT_PER_MINUTE", 300, 1, 1_000_000),
		ContactQueueMax:  r.number("CONTACT_QUEUE_MAX", 5000, 1, 1_000_000),

		// The limits have room for an attachment of 100 MB, the daily one for four,
		// because one source address gets a quarter of it.
		AttachmentDir:       r.required("ATTACHMENT_DIR"),
		AttachmentTTL:       days(r.number("ATTACHMENT_TTL_DAYS", 45, 1, 730)),
		AttachmentUploadTTL: time.Duration(r.number("ATTACHMENT_UNFINISHED_H", 24, 1, 168)) * time.Hour,
		AttachmentDayBytes:  r.megabytes("ATTACHMENT_RECIPIENT_DAILY_MB", 2048, 400),
		AttachmentLiveBytes: r.megabytes("ATTACHMENT_RECIPIENT_STORED_MB", 5120, 100),
		AttachmentAddrBytes: r.megabytes("ATTACHMENT_ADDRESS_DAILY_MB", 2048, 100),
		AttachmentAllBytes:  r.megabytes("ATTACHMENT_TOTAL_MB", 20480, 100),

		JournalKeep: days(r.number("JOURNAL_KEEP_DAYS", 90, 1, 3650)),

		WSPing: time.Duration(r.number("WS_PING_INTERVAL_S", 30, 1, 3600)) * time.Second,
		WSIdle: time.Duration(r.number("WS_IDLE_TIMEOUT_S", 90, 2, 7200)) * time.Second,

		WakePing:        time.Duration(r.number("WAKE_PING_INTERVAL_S", 240, 1, 3600)) * time.Second,
		WakeIdle:        time.Duration(r.number("WAKE_IDLE_TIMEOUT_S", 900, 2, 7200)) * time.Second,
		WakeScan:        5 * time.Second,
		PushInsecureDev: r.flag("PUSH_ALLOW_INSECURE_DEV"),

		RequestsPerMinute: r.number("REQUESTS_PER_MINUTE", 120, 1, 1_000_000),
		LookupsPerHour:    r.number("BUNDLE_FETCH_PER_HOUR", 60, 1, 1_000_000),
	}
	r.journal(s)
	r.addr(s)
	r.hosts(s)
	r.proxies(s)
	r.level(s)
	if s.WSIdle <= s.WSPing {
		r.fail("WS_IDLE_TIMEOUT_S", "must be longer than WS_PING_INTERVAL_S")
	}
	if s.WakeIdle <= s.WakePing {
		r.fail("WAKE_IDLE_TIMEOUT_S", "must be longer than WAKE_PING_INTERVAL_S")
	}
	// A message that waited until its last day may point to an attachment that
	// was uploaded just before it.
	if s.AttachmentTTL <= s.MessageTTL {
		r.fail("ATTACHMENT_TTL_DAYS", "must be longer than MESSAGE_TTL_DAYS")
	}
	if len(r.errs) > 0 {
		return nil, errors.Join(r.errs...)
	}
	return s, nil
}

func days(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }

// journal reads JOURNAL_FILE. Going without a journal has to be said, because
// nobody would notice before the day when it is needed.
func (r *reader) journal(s *Settings) {
	switch v := os.Getenv("JOURNAL_FILE"); v {
	case "":
		r.fail("JOURNAL_FILE", "not set; give a file outside the database's disk if possible, or \"off\"")
	case "off":
	default:
		s.JournalFile = v
	}
}

func (r *reader) addr(s *Settings) {
	if s.Addr == "" {
		return
	}
	host, port, err := net.SplitHostPort(s.Addr)
	if err != nil {
		r.fail("SERVER_ADDR", "must be HOST:PORT")
		return
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		r.fail("SERVER_ADDR", "port must be a number from 1 to 65535")
	}
	if s.PushInsecureDev && !loopback(host) {
		r.fail("PUSH_ALLOW_INSECURE_DEV", "for local tests only: SERVER_ADDR must be a loopback address such as 127.0.0.1:8080")
	}
}

// loopback reports whether host is a literal loopback address or localhost.
// An empty host and 0.0.0.0 listen everywhere and do not count.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func (r *reader) hosts(s *Settings) {
	for _, h := range list("SERVER_HOSTS") {
		n := reqauth.NormalizeHost(h)
		if !account.ValidHost(n) {
			r.fail("SERVER_HOSTS", "%q is not a host name with an optional port", h)
			continue
		}
		s.Hosts = append(s.Hosts, n)
	}
	if len(list("SERVER_HOSTS")) == 0 {
		r.fail("SERVER_HOSTS", "not set; list the names clients use for this server, for example chat.example.org")
	}
}

func (r *reader) proxies(s *Settings) {
	for _, e := range list("TRUSTED_PROXIES") {
		if p, err := netip.ParsePrefix(e); err == nil {
			s.TrustedProxies = append(s.TrustedProxies, p.Masked())
			continue
		}
		ip, err := netip.ParseAddr(e)
		if err != nil {
			r.fail("TRUSTED_PROXIES", "%q is neither an address nor a subnet", e)
			continue
		}
		s.TrustedProxies = append(s.TrustedProxies, netip.PrefixFrom(ip, ip.BitLen()))
	}
}

func (r *reader) level(s *Settings) {
	switch v := os.Getenv("LOG_LEVEL"); v {
	case "", "info":
		s.LogLevel = slog.LevelInfo
	case "debug":
		s.LogLevel = slog.LevelDebug
	case "warn":
		s.LogLevel = slog.LevelWarn
	case "error":
		s.LogLevel = slog.LevelError
	default:
		r.fail("LOG_LEVEL", "must be debug, info, warn or error")
	}
}
