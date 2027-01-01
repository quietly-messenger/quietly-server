package message_test

import (
	"context"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"

	"github.com/quietly-messenger/quietly-server/internal/api"
	"github.com/quietly-messenger/quietly-server/internal/config"
	"github.com/quietly-messenger/quietly-server/internal/message"
	"github.com/quietly-messenger/quietly-server/internal/storage/memory"
	"github.com/quietly-messenger/quietly-server/internal/testutil"
)

func newFixture(t *testing.T) (*memory.Store, *message.Service, config.Limits, *testutil.Fixture, *testutil.Fixture) {
	t.Helper()
	store := memory.New()
	limits := testutil.Limits()
	alice := testutil.NewAccount(t, store, limits, "alice")
	bob := testutil.NewAccount(t, store, limits, "bob")
	return store, message.New(store, limits), limits, alice, bob
}

func TestSubmitValidatesPayload(t *testing.T) {
	_, svc, limits, alice, _ := newFixture(t)
	ctx := context.Background()

	_, err := svc.Submit(ctx, api.MessageSubmit{
		V:         api.Version,
		Recipient: api.Recipient{UserID: alice.UserID, DeviceID: alice.DeviceID},
		Sealed:    nil,
	}, alice.Token, time.Now())
	if code := errCode(t, err); code != api.CodeInvalidPayload {
		t.Fatalf("empty sealed: code=%q err=%v", code, err)
	}

	_, err = svc.Submit(ctx, api.MessageSubmit{
		V:         api.Version,
		Recipient: api.Recipient{UserID: alice.UserID, DeviceID: alice.DeviceID},
		Sealed:    make([]byte, limits.SealedBlobMax+1),
	}, alice.Token, time.Now())
	if code := errCode(t, err); code != api.CodePayloadTooLarge {
		t.Fatalf("oversized sealed: code=%q err=%v", code, err)
	}

	_, err = svc.Submit(ctx, api.MessageSubmit{
		V:         api.Version,
		Recipient: api.Recipient{UserID: "not-a-uuid", DeviceID: 1},
		Sealed:    make([]byte, 32),
	}, alice.Token, time.Now())
	if code := errCode(t, err); code != api.CodeDeliveryRejected {
		t.Fatalf("bad recipient uuid: code=%q err=%v", code, err)
	}
}

// TestSubmitCollapsesRecipientFailures is the §12.13 anti-oracle requirement:
// wrong token, unknown user, unknown device, and revoked device must all look
// identical — same code (and HTTP status) with no distinguishing detail.
func TestSubmitCollapsesRecipientFailures(t *testing.T) {
	store, svc, _, alice, _ := newFixture(t)
	ctx := context.Background()

	if err := store.RevokeDevice(ctx, alice.UserID, alice.DeviceID); err != nil {
		t.Fatal(err)
	}

	type probe struct {
		name  string
		req   api.MessageSubmit
		token []byte
	}
	probes := []probe{
		{"wrong token", api.MessageSubmit{
			V:         api.Version,
			Recipient: api.Recipient{UserID: alice.UserID, DeviceID: alice.DeviceID},
			Sealed:    make([]byte, 32),
		}, make([]byte, len(alice.Token))},
		{"unknown user", api.MessageSubmit{
			V:         api.Version,
			Recipient: api.Recipient{UserID: "00000000-0000-4000-8000-000000000000", DeviceID: 1},
			Sealed:    make([]byte, 32),
		}, alice.Token},
		{"unknown device", api.MessageSubmit{
			V:         api.Version,
			Recipient: api.Recipient{UserID: alice.UserID, DeviceID: 9},
			Sealed:    make([]byte, 32),
		}, alice.Token},
		{"revoked device", api.MessageSubmit{
			V:         api.Version,
			Recipient: api.Recipient{UserID: alice.UserID, DeviceID: alice.DeviceID},
			Sealed:    make([]byte, 32),
		}, alice.Token},
	}

	var codes []api.ErrorCode
	var messages []string
	for _, p := range probes {
		_, err := svc.Submit(ctx, p.req, p.token, time.Now())
		ae := api.AsAPIError(err)
		if ae == nil {
			t.Fatalf("%s: expected delivery_rejected, got %v", p.name, err)
		}
		if ae.Code != api.CodeDeliveryRejected {
			t.Fatalf("%s: code=%q, want delivery_rejected", p.name, ae.Code)
		}
		codes = append(codes, ae.Code)
		messages = append(messages, ae.Error())
	}
	for i := range messages {
		if messages[i] != messages[0] {
			t.Fatalf("failure messages differ (oracle): %q vs %q", messages[i], messages[0])
		}
	}
}

func TestNotBefore(t *testing.T) {
	now := time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)

	if got := message.NotBefore(now, 0, nil); !got.Equal(now) {
		t.Fatalf("NotBefore(0) = %v, want %v", got, now)
	}
	if got := message.NotBefore(now, -5, nil); !got.Equal(now) {
		t.Fatalf("NotBefore(-5) = %v, want %v", got, now)
	}
	full := func(n int) int { return n - 1 } // max of [0, jitterMs]
	if got := message.NotBefore(now, 1000, full); !got.Equal(now.Add(time.Second)) {
		t.Fatalf("NotBefore(full) = %v, want %v", got, now.Add(time.Second))
	}
	zero := func(n int) int { return 0 }
	if got := message.NotBefore(now, 1000, zero); !got.Equal(now) {
		t.Fatalf("NotBefore(zero) = %v, want %v", got, now)
	}
}

func TestFetchDefaultsTo100AndCapsAtMax(t *testing.T) {
	_, svc, limits, alice, _ := newFixture(t)
	ctx := context.Background()
	base := time.Now()

	for i := 0; i < 105; i++ {
		if _, err := svc.Submit(ctx, api.MessageSubmit{
			V:         api.Version,
			Recipient: api.Recipient{UserID: alice.UserID, DeviceID: alice.DeviceID},
			Sealed:    make([]byte, 16),
		}, alice.Token, base.Add(time.Duration(i-105)*time.Millisecond)); err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
	}

	// No limit: §12.14 default of 100, with remaining=1 signalling more.
	resp, err := svc.Fetch(ctx, alice.UserID, alice.DeviceID, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Messages) != 100 {
		t.Fatalf("default fetch returned %d, want 100", len(resp.Messages))
	}
	if resp.Remaining != 1 {
		t.Fatalf("remaining=%d, want 1", resp.Remaining)
	}
	// Messages are oldest first.
	if resp.Messages[0].ServerTS >= resp.Messages[99].ServerTS {
		t.Fatal("messages not ordered oldest first")
	}

	// Above fetch_limit_max is clamped, not an error.
	resp, err = svc.Fetch(ctx, alice.UserID, alice.DeviceID, time.Now(), limits.FetchLimitMax+1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Messages) != 105 {
		t.Fatalf("clamped fetch returned %d, want 105", len(resp.Messages))
	}

	// Explicit limit is honored.
	resp, err = svc.Fetch(ctx, alice.UserID, alice.DeviceID, time.Now(), 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Messages) != 3 || resp.Remaining != 1 {
		t.Fatalf("limit fetch: n=%d remaining=%d", len(resp.Messages), resp.Remaining)
	}
}

func TestAckIsIdempotentAndScopedToRecipient(t *testing.T) {
	store, svc, _, alice, bob := newFixture(t)
	ctx := context.Background()

	m, err := svc.Submit(ctx, api.MessageSubmit{
		V:         api.Version,
		Recipient: api.Recipient{UserID: alice.UserID, DeviceID: alice.DeviceID},
		Sealed:    make([]byte, 32),
	}, alice.Token, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// Bob cannot ack Alice's message.
	err = svc.Ack(ctx, bob.UserID, bob.DeviceID, m.ID)
	if code := errCode(t, err); code != api.CodeForbidden {
		t.Fatalf("foreign ack: code=%q err=%v", code, err)
	}

	// Alice acks: ok, and acking again is still ok (idempotent).
	if err := svc.Ack(ctx, alice.UserID, alice.DeviceID, m.ID); err != nil {
		t.Fatalf("ack: %v", err)
	}
	if err := svc.Ack(ctx, alice.UserID, alice.DeviceID, m.ID); err != nil {
		t.Fatalf("re-ack: %v", err)
	}
	// Unknown id is also fine.
	if err := svc.Ack(ctx, alice.UserID, alice.DeviceID, "01JQ8Z4K7VXN2M9P0T3RWY6C5B"); err != nil {
		t.Fatalf("ack unknown: %v", err)
	}

	list, err := store.ListMessages(ctx, alice.UserID, alice.DeviceID, time.Now(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("message survived ack: %v", list)
	}
}

func TestDeleteExpiredMessages(t *testing.T) {
	store, svc, limits, alice, _ := newFixture(t)
	ctx := context.Background()

	if _, err := svc.Submit(ctx, api.MessageSubmit{
		V:         api.Version,
		Recipient: api.Recipient{UserID: alice.UserID, DeviceID: alice.DeviceID},
		Sealed:    make([]byte, 32),
	}, alice.Token, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Nothing expired yet.
	if n, err := store.DeleteExpiredMessages(ctx, time.Now()); err != nil || n != 0 {
		t.Fatalf("early cleanup n=%d err=%v", n, err)
	}
	// Past the TTL: deleted.
	future := time.Now().Add(time.Duration(limits.MessageTTLDays+1) * 24 * time.Hour)
	n, err := store.DeleteExpiredMessages(ctx, future)
	if err != nil || n != 1 {
		t.Fatalf("cleanup n=%d err=%v, want 1", n, err)
	}
}

func errCode(t *testing.T, err error) api.ErrorCode {
	t.Helper()
	if err == nil {
		return ""
	}
	if ae := api.AsAPIError(err); ae != nil {
		return ae.Code
	}
	t.Fatalf("non-API error: %v", err)
	return ""
}

// --- Delivery receipts (TASK-003 B, §12.16) ---

// receiptToken returns n CSPRNG bytes to use as a receipt token.
func receiptToken(t *testing.T, n int) api.Bytes {
	t.Helper()
	b := make([]byte, n)
	if err := cryptocore.RandomBytes(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// submitReceiptToken submits a message for alice carrying tok and returns its
// id.
func submitReceiptToken(t *testing.T, svc *message.Service, alice *testutil.Fixture, tok api.Bytes, now time.Time) string {
	t.Helper()
	m, err := svc.Submit(context.Background(), api.MessageSubmit{
		V:            api.Version,
		Recipient:    api.Recipient{UserID: alice.UserID, DeviceID: alice.DeviceID},
		Sealed:       make([]byte, 32),
		ReceiptToken: tok,
	}, alice.Token, now)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	return m.ID
}

func fetchReceipts(t *testing.T, svc *message.Service, now time.Time, toks ...api.Bytes) *api.ReceiptsResponse {
	t.Helper()
	resp, err := svc.FetchReceipts(context.Background(), api.ReceiptsFetchRequest{V: api.Version, Tokens: toks}, now)
	if err != nil {
		t.Fatalf("fetch receipts: %v", err)
	}
	return resp
}

// TestDeliveryReceiptLifecycle pins B2/B4/B5: a receipt appears exactly once
// when the token-bearing message is acked, is only readable with that token,
// is re-served inside the redelivery window (lost-response recovery), and is
// retired after the window closes.
func TestDeliveryReceiptLifecycle(t *testing.T) {
	_, svc, limits, alice, _ := newFixture(t)
	ctx := context.Background()
	now := time.Now()
	tok := receiptToken(t, limits.ReceiptTokenBytes)

	id := submitReceiptToken(t, svc, alice, tok, now)

	// Nothing before the ack.
	if resp := fetchReceipts(t, svc, now, tok); len(resp.Receipts) != 0 {
		t.Fatalf("receipt before ack: %+v", resp.Receipts)
	}

	if err := svc.Ack(ctx, alice.UserID, alice.DeviceID, id); err != nil {
		t.Fatalf("ack: %v", err)
	}
	resp := fetchReceipts(t, svc, now, tok)
	if len(resp.Receipts) != 1 || resp.Receipts[0].MessageID != id {
		t.Fatalf("receipts after ack: %+v", resp.Receipts)
	}
	if resp.Receipts[0].DeliveredAt <= 0 {
		t.Fatalf("delivered_at = %d", resp.Receipts[0].DeliveredAt)
	}

	// Re-acking is idempotent and adds no second receipt; duplicate tokens in
	// one request are deduplicated.
	if err := svc.Ack(ctx, alice.UserID, alice.DeviceID, id); err != nil {
		t.Fatalf("re-ack: %v", err)
	}
	if resp := fetchReceipts(t, svc, now, tok, tok, tok); len(resp.Receipts) != 1 {
		t.Fatalf("deduped fetch returned %d receipts", len(resp.Receipts))
	}

	// The token is the capability: any other token learns nothing.
	other := receiptToken(t, limits.ReceiptTokenBytes)
	if resp := fetchReceipts(t, svc, now, other); len(resp.Receipts) != 0 {
		t.Fatalf("foreign token returned %+v", resp.Receipts)
	}

	// Inside the redelivery window a lost response is re-served.
	window := time.Duration(limits.ReceiptRedeliveryS) * time.Second
	if resp := fetchReceipts(t, svc, now.Add(window-1*time.Second), tok); len(resp.Receipts) != 1 {
		t.Fatalf("receipt not re-served inside the window: %+v", resp.Receipts)
	}
	// Once the window has closed since the last serve, it is retired.
	if resp := fetchReceipts(t, svc, now.Add(2*window), tok); len(resp.Receipts) != 0 {
		t.Fatalf("receipt served after the window: %+v", resp.Receipts)
	}
}

// TestReceiptSweeperRetiresOnlyWhatIsDue pins B5: the sweeper deletes fetched
// receipts whose redelivery window closed and unfetched receipts past
// retention, and nothing else.
func TestReceiptSweeperRetiresOnlyWhatIsDue(t *testing.T) {
	store, svc, limits, alice, _ := newFixture(t)
	ctx := context.Background()
	now := time.Now()

	tokFetched := receiptToken(t, limits.ReceiptTokenBytes)
	idFetched := submitReceiptToken(t, svc, alice, tokFetched, now)
	if err := svc.Ack(ctx, alice.UserID, alice.DeviceID, idFetched); err != nil {
		t.Fatal(err)
	}
	if resp := fetchReceipts(t, svc, now, tokFetched); len(resp.Receipts) != 1 {
		t.Fatalf("fetched receipt missing: %+v", resp.Receipts)
	}

	tokUnfetched := receiptToken(t, limits.ReceiptTokenBytes)
	idUnfetched := submitReceiptToken(t, svc, alice, tokUnfetched, now)
	if err := svc.Ack(ctx, alice.UserID, alice.DeviceID, idUnfetched); err != nil {
		t.Fatal(err)
	}

	// Sweep with the window long closed but retention wide open: only the
	// fetched receipt goes.
	n, err := store.DeleteStaleReceipts(ctx, now.Add(time.Minute), now.Add(-time.Duration(limits.ReceiptRetentionDays)*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("swept %d receipts, want 1", n)
	}
	if resp := fetchReceipts(t, svc, now, tokFetched); len(resp.Receipts) != 0 {
		t.Fatalf("fetched receipt survived the sweep: %+v", resp.Receipts)
	}
	if resp := fetchReceipts(t, svc, now, tokUnfetched); len(resp.Receipts) != 1 {
		t.Fatalf("unfetched receipt missing: %+v", resp.Receipts)
	}

	// Now retention closes on everything and the rest goes too.
	n, err = store.DeleteStaleReceipts(ctx, now.Add(time.Minute), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("swept %d receipts, want 1", n)
	}
}

// TestSubmitValidatesReceiptToken pins B1: the token is optional, and when
// present must be exactly receipt_token_bytes long.
func TestSubmitValidatesReceiptToken(t *testing.T) {
	_, svc, limits, alice, _ := newFixture(t)
	ctx := context.Background()
	now := time.Now()
	recipient := api.Recipient{UserID: alice.UserID, DeviceID: alice.DeviceID}

	for _, n := range []int{1, 31, 33, limits.ReceiptTokenBytes + 1} {
		_, err := svc.Submit(ctx, api.MessageSubmit{
			V: api.Version, Recipient: recipient, Sealed: make([]byte, 32),
			ReceiptToken: receiptToken(t, n),
		}, alice.Token, now)
		if code := errCode(t, err); code != api.CodeInvalidPayload {
			t.Fatalf("token length %d: code=%q", n, code)
		}
	}

	// Absent and zero-length are both fine (empty means "no receipt wanted").
	for _, tok := range []api.Bytes{nil, {}} {
		if _, err := svc.Submit(ctx, api.MessageSubmit{
			V: api.Version, Recipient: recipient, Sealed: make([]byte, 32), ReceiptToken: tok,
		}, alice.Token, now); err != nil {
			t.Fatalf("submit without token: %v", err)
		}
	}
}

// TestFetchReceiptsValidation pins B2: empty is valid, malformed or oversized
// token lists are invalid_payload, and unknown tokens simply match nothing.
func TestFetchReceiptsValidation(t *testing.T) {
	_, svc, limits, _, _ := newFixture(t)
	ctx := context.Background()
	now := time.Now()

	if resp := fetchReceipts(t, svc, now); resp.V != api.Version || len(resp.Receipts) != 0 {
		t.Fatalf("empty fetch: %+v", resp)
	}

	// Unknown (but well-formed) tokens match nothing.
	if resp := fetchReceipts(t, svc, now, receiptToken(t, limits.ReceiptTokenBytes)); len(resp.Receipts) != 0 {
		t.Fatalf("unknown token: %+v", resp.Receipts)
	}

	// Wrong token length in the list.
	_, err := svc.FetchReceipts(ctx, api.ReceiptsFetchRequest{V: api.Version, Tokens: []api.Bytes{receiptToken(t, 31)}}, now)
	if code := errCode(t, err); code != api.CodeInvalidPayload {
		t.Fatalf("short token: code=%q", code)
	}

	// Over the per-request cap (deduplicating does not save an oversized list).
	tooMany := make([]api.Bytes, limits.ReceiptFetchMax+1)
	for i := range tooMany {
		tooMany[i] = make([]byte, limits.ReceiptTokenBytes)
	}
	_, err = svc.FetchReceipts(ctx, api.ReceiptsFetchRequest{V: api.Version, Tokens: tooMany}, now)
	if code := errCode(t, err); code != api.CodeInvalidPayload {
		t.Fatalf("oversized list: code=%q", code)
	}
}

// TestAckWithoutTokenAndUndeliveredCopiesLeaveNoReceipt pins B3: receipts exist
// only for token-bearing messages that were actually acked.
func TestAckWithoutTokenAndUndeliveredCopiesLeaveNoReceipt(t *testing.T) {
	store, svc, limits, alice, _ := newFixture(t)
	ctx := context.Background()
	now := time.Now()

	// Ack of a token-less message leaves nothing behind.
	id := submitReceiptToken(t, svc, alice, nil, now)
	if err := svc.Ack(ctx, alice.UserID, alice.DeviceID, id); err != nil {
		t.Fatal(err)
	}
	if resp := fetchReceipts(t, svc, now, receiptToken(t, limits.ReceiptTokenBytes)); len(resp.Receipts) != 0 {
		t.Fatalf("token-less ack produced %+v", resp.Receipts)
	}

	// A token-bearing message that expires undelivered produces no receipt.
	tokExpired := receiptToken(t, limits.ReceiptTokenBytes)
	submitReceiptToken(t, svc, alice, tokExpired, now)
	if _, err := store.DeleteExpiredMessages(ctx, now.Add(time.Duration(limits.MessageTTLDays+1)*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if resp := fetchReceipts(t, svc, now, tokExpired); len(resp.Receipts) != 0 {
		t.Fatalf("expiry produced %+v", resp.Receipts)
	}

	// Device revocation purges the queue without receipts.
	tokRevoked := receiptToken(t, limits.ReceiptTokenBytes)
	submitReceiptToken(t, svc, alice, tokRevoked, now)
	if err := store.DeleteMessagesForDevice(ctx, alice.UserID, alice.DeviceID); err != nil {
		t.Fatal(err)
	}
	if resp := fetchReceipts(t, svc, now, tokRevoked); len(resp.Receipts) != 0 {
		t.Fatalf("revocation produced %+v", resp.Receipts)
	}
}

// TestSubmitMetersPerRecipient is the regression test for audit M5 (§6.1): a
// token holder rotating source addresses is still bounded per recipient
// device, and a recipient's queue cannot grow past MaxQueuedPerDevice.
func TestSubmitMetersPerRecipient(t *testing.T) {
	store := memory.New()
	limits := testutil.Limits()
	limits.RecipientMessagesPerMinute = 3
	limits.MaxQueuedPerDevice = 1000
	alice := testutil.NewAccount(t, store, limits, "alice")
	bob := testutil.NewAccount(t, store, limits, "bob")
	svc := message.New(store, limits)
	ctx := context.Background()
	submit := func(f *testutil.Fixture) error {
		_, err := svc.Submit(ctx, api.MessageSubmit{
			V:         api.Version,
			Recipient: api.Recipient{UserID: f.UserID, DeviceID: f.DeviceID},
			Sealed:    make([]byte, 16),
		}, f.Token, time.Now())
		return err
	}
	for i := 0; i < 3; i++ {
		if err := submit(alice); err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
	}
	if code := errCode(t, submit(alice)); code != api.CodeRateLimited {
		t.Fatalf("4th message to one recipient: code=%q, want rate_limited", code)
	}
	// Another recipient has its own budget.
	if err := submit(bob); err != nil {
		t.Fatalf("other recipient throttled: %v", err)
	}
}

func TestSubmitRespectsQueueCap(t *testing.T) {
	store := memory.New()
	limits := testutil.Limits()
	limits.MaxQueuedPerDevice = 2
	alice := testutil.NewAccount(t, store, limits, "alice")
	svc := message.New(store, limits)
	ctx := context.Background()
	var last error
	for i := 0; i < 3; i++ {
		_, last = svc.Submit(ctx, api.MessageSubmit{
			V:         api.Version,
			Recipient: api.Recipient{UserID: alice.UserID, DeviceID: alice.DeviceID},
			Sealed:    make([]byte, 16),
		}, alice.Token, time.Now())
	}
	if code := errCode(t, last); code != api.CodeRateLimited {
		t.Fatalf("message past the queue cap: code=%q, want rate_limited", code)
	}
	// A wrong token still gets the uniform delivery_rejected, never rate_limited.
	_, err := svc.Submit(ctx, api.MessageSubmit{
		V:         api.Version,
		Recipient: api.Recipient{UserID: alice.UserID, DeviceID: alice.DeviceID},
		Sealed:    make([]byte, 16),
	}, []byte("wrong"), time.Now())
	if code := errCode(t, err); code != api.CodeDeliveryRejected {
		t.Fatalf("wrong token on a full queue: code=%q, want delivery_rejected", code)
	}
}
