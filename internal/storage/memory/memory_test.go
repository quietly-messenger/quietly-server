package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/storage"
)

// TestMessagesRespectNotBefore covers the TASK-001 B fetch/pending split.
func TestMessagesRespectNotBefore(t *testing.T) {
	s := New()
	ctx := context.Background()
	now := time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)

	s.messages["past"] = &storage.Message{ID: "past", RecipientUserID: "u", RecipientDeviceID: 1, NotBefore: now.Add(-time.Hour)}
	s.messages["future"] = &storage.Message{ID: "future", RecipientUserID: "u", RecipientDeviceID: 1, NotBefore: now.Add(time.Hour)}

	future, err := s.PendingMessages(ctx, now, time.Time{}, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(future) != 1 || future[0].ID != "future" {
		t.Fatalf("PendingMessages = %v, want [future]", idsOf(future))
	}

	due, err := s.ListMessages(ctx, "u", 1, now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 1 || due[0].ID != "past" {
		t.Fatalf("ListMessages = %v, want [past]", idsOf(due))
	}
}

// TestPendingMessagesCursor walks the (not_before, id) keyset cursor across a
// backlog, including same-release-time ties (audit F-28 contract at the store
// layer).
func TestPendingMessagesCursor(t *testing.T) {
	s := New()
	ctx := context.Background()
	now := time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)
	at := now.Add(time.Hour)
	for _, id := range []string{"a", "b", "c"} {
		s.messages[id] = &storage.Message{ID: id, RecipientUserID: "u", RecipientDeviceID: 1, NotBefore: at}
	}
	s.messages["d"] = &storage.Message{ID: "d", RecipientUserID: "u", RecipientDeviceID: 1, NotBefore: at.Add(time.Second)}

	var got []string
	cursor, cursorID := time.Time{}, ""
	for page := 0; page < 3; page++ {
		ms, err := s.PendingMessages(ctx, now, cursor, cursorID, 2)
		if err != nil {
			t.Fatal(err)
		}
		if page == 2 {
			if len(ms) != 0 {
				t.Fatalf("final page = %v, want empty", idsOf(ms))
			}
			break
		}
		if len(ms) != 2 {
			t.Fatalf("page %d = %v, want 2 rows", page, idsOf(ms))
		}
		got = append(got, idsOf(ms)...)
		last := ms[len(ms)-1]
		cursor, cursorID = last.NotBefore, last.ID
	}
	want := []string{"a", "b", "c", "d"}
	if len(got) != len(want) {
		t.Fatalf("cursor walk = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("cursor walk = %v, want %v", got, want)
		}
	}
}

func idsOf(ms []storage.Message) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.ID)
	}
	return out
}

// TestPrunePreKeyIssuances covers the F-02 residual in the in-memory store:
// records older than the cutoff are dropped, fresh ones survive, and the
// returned count reflects what was removed.
func TestPrunePreKeyIssuances(t *testing.T) {
	s := New()
	ctx := context.Background()
	now := time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)
	s.SetNow(func() time.Time { return now })

	oldKey := storage.OneTimePreKey{ID: 7, PublicKey: []byte{1, 2, 3}}
	freshKey := storage.OneTimePreKey{ID: 8, PublicKey: []byte{4, 5, 6}}
	w1 := now.Truncate(24 * time.Hour)
	if err := s.RecordPreKeyIssuance(ctx, "bob", 1, w1, oldKey); err != nil {
		t.Fatal(err)
	}
	now = now.Add(25 * time.Hour)
	w2 := now.Truncate(24 * time.Hour)
	if err := s.RecordPreKeyIssuance(ctx, "carol", 1, w2, freshKey); err != nil {
		t.Fatal(err)
	}

	n, err := s.PrunePreKeyIssuances(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 1 {
		t.Fatalf("pruned %d records, want 1", n)
	}
	if _, _, err := s.GetPreKeyIssuance(ctx, "bob", 1, w1); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expired issuance error = %v, want ErrNotFound", err)
	}
	got, at, err := s.GetPreKeyIssuance(ctx, "carol", 1, w2)
	if err != nil {
		t.Fatalf("fresh issuance: %v", err)
	}
	if got.ID != freshKey.ID || !at.Equal(now) {
		t.Fatalf("fresh issuance = %+v at %v, want id %d at %v", got, at, freshKey.ID, now)
	}
}

// deleteTestDevice builds a device record; the store never validates crypto,
// so zero-filled key material is enough.
func deleteTestDevice() *storage.Device {
	zeros := func() []byte { return make([]byte, 32) }
	return &storage.Device{
		IdentityKeyDH:     zeros(),
		IdentityKeySig:    zeros(),
		IdentityBinding:   make([]byte, 64),
		SignedPreKeyID:    1,
		SignedPreKey:      zeros(),
		SignedPreKeySig:   make([]byte, 64),
		DeliveryToken:     zeros(),
		DeliveryTokenHash: zeros(),
	}
}

// TestUsernameHoldLifecycle covers the §12.17 store semantics: deletion
// cascades everything the account owns, reserves the username, registration
// fails while the hold is live and succeeds once the store clock has passed
// it, and the sweeper retires expired holds.
func TestUsernameHoldLifecycle(t *testing.T) {
	s := New()
	ctx := context.Background()
	base := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	s.SetNow(func() time.Time { return base })

	u, d, err := s.CreateAccountWithDevice(ctx, "alice", deleteTestDevice(),
		[]storage.OneTimePreKey{{ID: 1, PublicKey: make([]byte, 32)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.EnqueueMessage(ctx, &storage.Message{
		ID: "m1", RecipientUserID: u.ID, RecipientDeviceID: d.ID,
		Sealed: []byte("x"), ServerTS: base, TTLExpiresAt: base.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueOneTimePreKey(ctx, u.ID, d.ID, base); err != nil {
		t.Fatal(err)
	}

	holdUntil := base.Add(30 * 24 * time.Hour)
	if err := s.DeleteAccount(ctx, u.ID, holdUntil); err != nil {
		t.Fatal(err)
	}

	// Everything the account owned is gone.
	if _, err := s.GetUserByUsername(ctx, "alice"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("user lookup error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetDevice(ctx, u.ID, d.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("device lookup error = %v, want ErrNotFound", err)
	}
	if n, err := s.CountAvailablePreKeys(ctx, u.ID, d.ID); err != nil || n != 0 {
		t.Fatalf("available prekeys = %d, %v; want 0", n, err)
	}
	if _, _, err := s.GetPreKeyIssuance(ctx, u.ID, d.ID, base); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("issuance survived deletion: %v", err)
	}
	if msgs, err := s.ListMessages(ctx, u.ID, d.ID, base.Add(time.Hour), 10); err != nil || len(msgs) != 0 {
		t.Fatalf("messages survived deletion: %v, %v", idsOf(msgs), err)
	}

	// While the hold is live the username reads as taken and cannot be
	// re-registered.
	if held, err := s.UsernameHeld(ctx, "alice", base); err != nil || !held {
		t.Fatalf("UsernameHeld = %v, %v; want true", held, err)
	}
	if _, _, err := s.CreateAccountWithDevice(ctx, "alice", deleteTestDevice(), nil); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("re-register under hold error = %v, want ErrConflict", err)
	}

	// Once the store clock passes the hold, registration succeeds.
	s.SetNow(func() time.Time { return holdUntil.Add(time.Second) })
	if held, err := s.UsernameHeld(ctx, "alice", holdUntil.Add(time.Second)); err != nil || held {
		t.Fatalf("expired hold still live: %v, %v", held, err)
	}
	u2, _, err := s.CreateAccountWithDevice(ctx, "alice", deleteTestDevice(), nil)
	if err != nil {
		t.Fatalf("re-register after hold: %v", err)
	}
	if u2.ID == u.ID {
		t.Fatal("re-registration reused the deleted user id")
	}

	// The sweeper retires the expired row.
	if n, err := s.PruneUsernameHolds(ctx, holdUntil.Add(2*time.Second)); err != nil || n != 1 {
		t.Fatalf("PruneUsernameHolds = %d, %v; want 1", n, err)
	}

	// Deleting a second time (the store no longer has the user) is a no-op.
	if err := s.DeleteAccount(ctx, u.ID, holdUntil); err != nil {
		t.Fatalf("re-delete: %v", err)
	}
}
