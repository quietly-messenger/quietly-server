package webpush

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The example of RFC 8291, section 5 and appendix A.
func TestRFC8291Example(t *testing.T) {
	as, err := ecdh.P256().NewPrivateKey(b64(t, "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	target := &Target{
		P256DH: b64(t, "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"),
		Auth:   b64(t, "BTBZMqHH6r4Tts7J_aSIgg"),
	}
	got, err := encrypt(target, []byte("When I grow up, I want to be a watermelon"), 0, as, b64(t, "DGv6ra1nlYgDCS1FRnbzlw"))
	if err != nil {
		t.Fatal(err)
	}
	want := "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6Tlz" +
		"AC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
	if s := base64.RawURLEncoding.EncodeToString(got); s != want {
		t.Errorf("got  %s\nwant %s", s, want)
	}
}

func testTarget(t *testing.T, endpoint string) *Target {
	t.Helper()
	ua, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Target{Endpoint: endpoint, P256DH: ua.PublicKey().Bytes(), Auth: make([]byte, AuthSize)}
}

func testSender(t *testing.T) *Sender {
	t.Helper()
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSender(key, "https://chat.example.org", true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSend(t *testing.T) {
	var got http.Header
	var size int64
	status := http.StatusCreated
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, size = r.Header, r.ContentLength
		w.WriteHeader(status)
	}))
	defer srv.Close()
	s := testSender(t)
	target := testTarget(t, srv.URL+"/up?id=1")

	if err := s.Send(context.Background(), target, []byte("short")); err != nil {
		t.Fatal(err)
	}
	first := size
	if err := s.Send(context.Background(), target, []byte(strings.Repeat("x", 200))); err != nil {
		t.Fatal(err)
	}
	if size != first {
		t.Errorf("messages of %d and %d bytes: the provider can tell them apart", first, size)
	}
	for k, want := range map[string]string{"Urgency": "high", "Topic": "quietly", "Ttl": "86400", "Content-Encoding": "aes128gcm"} {
		if got.Get(k) != want {
			t.Errorf("%s: %q", k, got.Get(k))
		}
	}
	checkVAPID(t, s, got.Get("Authorization"), srv.URL)

	status = http.StatusGone
	if err := s.Send(context.Background(), target, nil); !errors.Is(err, ErrGone) {
		t.Errorf("410: %v", err)
	}
	status = http.StatusInternalServerError
	if err := s.Send(context.Background(), target, nil); err == nil || errors.Is(err, ErrGone) {
		t.Errorf("500: %v", err)
	}
	srv.Close()
	if err := s.Send(context.Background(), target, nil); err == nil || strings.Contains(err.Error(), "/up?id=1") {
		t.Errorf("unreachable: %v", err)
	}
}

func checkVAPID(t *testing.T, s *Sender, header, audience string) {
	t.Helper()
	token, key, ok := strings.Cut(strings.TrimPrefix(header, "vapid t="), ", k=")
	if !ok || key != base64.RawURLEncoding.EncodeToString(s.PublicKey()) {
		t.Fatalf("authorization %q", header)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q", token)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig := b64(t, parts[2])
	if !ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("the token's signature does not verify")
	}
	var claims struct {
		Aud, Sub string
		Exp      int64
	}
	if err := json.Unmarshal(b64(t, parts[1]), &claims); err != nil {
		t.Fatal(err)
	}
	if left := time.Until(time.Unix(claims.Exp, 0)); claims.Aud != audience || claims.Sub != "https://chat.example.org" || left <= 0 || left > 24*time.Hour {
		t.Errorf("claims %+v", claims)
	}
}

func TestSendObeysTheAddressRules(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	s := testSender(t)
	s.allowInsecure = false
	if err := s.Send(context.Background(), testTarget(t, srv.URL), nil); err == nil || hit {
		t.Errorf("a loopback endpoint was used: %v", err)
	}
	// A name that passes the check of the URL and resolves to a private address.
	s.client = NewClient(time.Second, false)
	if err := s.Send(context.Background(), testTarget(t, "https://localhost.localdomain./x"), nil); err == nil || hit {
		t.Errorf("got %v", err)
	}
}

func TestCheck(t *testing.T) {
	good := testTarget(t, "https://push.example/up")
	if err := good.Check(false); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Target){
		"endpoint":  func(t *Target) { t.Endpoint = "https://10.0.0.1/up" },
		"key":       func(t *Target) { t.P256DH = make([]byte, 65) },
		"short key": func(t *Target) { t.P256DH = t.P256DH[:64] },
		"auth":      func(t *Target) { t.Auth = t.Auth[:15] },
	} {
		bad := *good
		change(&bad)
		if bad.Check(false) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
