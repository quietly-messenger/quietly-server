package blobs_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/blobs"
	"github.com/quietly-messenger/quietly-server/internal/testkit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// A client may hang up at any moment, also while the database commits. What is
// counted as stored still has to be what is stored.
func TestHangingUpDoesNotFalsifyTheCount(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	const plenty = 1 << 50
	b, err := blobs.New(t.Context(), s.Store, blobs.Config{
		Dir: t.TempDir(), TTL: 45 * 24 * time.Hour, UnfinishedTTL: 24 * time.Hour,
		MaxOpen: 1 << 30, DayBytes: plenty, StoredBytes: plenty, AddrDayBytes: plenty, TotalBytes: plenty,
	}, func(context.Context, string, []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	object, key := testkit.Object(t, 1), testkit.Random(32)
	hash := sha256.Sum256(key)
	size := int64(len(object))
	hangUp := func() context.Context {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(rand.N(8*time.Millisecond), cancel)
		return ctx
	}
	for range 200 {
		out, err := b.Create(t.Context(), "a", nil, &wire.CreateAttachment{V: wire.Version, Recipient: bob.Acc.ID.String(), Size: size, WriteHash: hash[:]})
		if err != nil {
			t.Fatal(err)
		}
		h := blobs.Handle{ID: out.ID, WriteKey: key}
		_ = b.PutPart(hangUp(), "a", h, 0, size, bytes.NewReader(object), func() {})
		_ = b.Delete(hangUp(), h)
	}
	stored, err := s.Store.AttachmentBytes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Stored(); got != stored {
		t.Errorf("counted %d, stored %d", got, stored)
	}
}
