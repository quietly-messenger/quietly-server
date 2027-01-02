// Package blobs stores encrypted attachments (api/v2/PROTOCOL.md §10.2). An
// object belongs to nobody the server could name except its recipient, whose
// contact token allowed the upload. Whoever knows its id may download it.
package blobs

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/quietly-messenger/quietly-crypto/attachment"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/quota"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

const (
	keySize = 32 // of ids, write keys and hashes

	// idleCounts is how long an unfinished upload takes one of the recipient's
	// places after its last part. Otherwise a few requests would block them for
	// a day. It can still be continued after that.
	idleCounts = 30 * time.Minute

	// storeTimeout bounds a write to the database that does not end with the
	// request.
	storeTimeout = 10 * time.Second
)

// Config holds the parameters of §17 that matter here.
type Config struct {
	Dir           string
	TTL           time.Duration
	UnfinishedTTL time.Duration
	MaxOpen       int   // unfinished uploads per recipient
	DayBytes      int64 // received per recipient and day
	StoredBytes   int64 // stored at once per recipient
	AddrDayBytes  int64 // received per source address and day
	TotalBytes    int64 // stored by the whole server
}

// Gate decides whether a token allows uploads for an account.
type Gate func(ctx context.Context, userID string, token []byte) error

// Service is the attachment store.
type Service struct {
	store *db.Store
	files *files
	cfg   Config
	gate  Gate
	bytes *quota.Counter
	addrs quota.Addresses
	open  openUploads
	room  room
	// recipients keeps parts for one recipient in line before they take a
	// connection to the database. Several may share a lock.
	recipients [64]sync.Mutex
	now        func() time.Time
}

// New opens the directory and counts what is stored.
func New(ctx context.Context, store *db.Store, cfg Config, gate Gate) (*Service, error) {
	f, err := openFiles(cfg.Dir)
	if err != nil {
		return nil, fmt.Errorf("attachment directory: %w", err)
	}
	s := &Service{store: store, files: f, cfg: cfg, gate: gate, bytes: quota.NewCounter(24 * time.Hour), now: time.Now}
	if err := s.recount(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// room is what the attachments of the whole server take up.
type room struct {
	mu       sync.Mutex
	stored   int64 // as in the database
	reserved int64 // for parts that are coming in

	// changing is held for reading while a change of the database is under way
	// that stored does not show yet.
	changing sync.RWMutex
}

func (r *room) reserve(n, limit int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stored+r.reserved+n > limit {
		return false
	}
	r.reserved += n
	return true
}

func (r *room) release(n int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reserved -= n
}

func (r *room) add(n int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stored += n
}

func (r *room) fits(n, limit int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stored+r.reserved+n <= limit
}

// recount reads from the database what is stored.
func (s *Service) recount(ctx context.Context) error {
	s.room.changing.Lock()
	defer s.room.changing.Unlock()
	stored, err := s.store.AttachmentBytes(ctx)
	if err != nil {
		return err
	}
	s.room.mu.Lock()
	defer s.room.mu.Unlock()
	s.room.stored = stored
	return nil
}

// change runs a transaction that changes how much is stored by the number that
// it returns. It goes on if the client hangs up, because nobody would know then
// whether it took effect. If that is unknown all the same, it is counted anew.
func (s *Service) change(ctx context.Context, fn func(context.Context) (int64, error)) error {
	ctx = context.WithoutCancel(ctx)
	err := s.changeCounted(ctx, fn)
	if err != nil && !db.Expected(err) && !noSpace(err) {
		ctx, cancel := context.WithTimeout(ctx, storeTimeout)
		defer cancel()
		if err := s.recount(ctx); err != nil {
			slog.Warn("count the attachments", "error", err) // the next clean-up does
		}
	}
	return err
}

func (s *Service) changeCounted(ctx context.Context, fn func(context.Context) (int64, error)) error {
	s.room.changing.RLock()
	defer s.room.changing.RUnlock()
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	n, err := fn(ctx)
	if err == nil {
		s.room.add(n)
	}
	return err
}

// recipient returns the lock for changes of a recipient's objects.
func (s *Service) recipient(userID string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(userID))
	return &s.recipients[h.Sum32()%uint32(len(s.recipients))]
}

func notFound() error { return wire.Errorf(wire.CodeNotFound, "no such attachment") }

func storageFull() error {
	return wire.Errorf(wire.CodeStorageFull, "the server has no room for attachments")
}

// Create serves POST /v2/attachments.
func (s *Service) Create(ctx context.Context, addr string, token []byte, in *wire.CreateAttachment) (*wire.AttachmentCreated, error) {
	if len(in.WriteHash) != keySize {
		return nil, wire.Errorf(wire.CodeInvalidPayload, "write_hash must be %d bytes", keySize)
	}
	if in.Size > attachment.MaxObjectSize {
		return nil, wire.Errorf(wire.CodePayloadTooLarge, "an attachment has at most %d bytes", int64(attachment.MaxObjectSize))
	}
	if !attachment.ValidObjectSize(in.Size) {
		return nil, wire.Errorf(wire.CodeInvalidPayload, "size is not one that padding produces")
	}
	if err := s.gate(ctx, in.Recipient, token); err != nil {
		return nil, err
	}
	now := s.now()
	if !s.room.fits(in.Size, s.cfg.TotalBytes) {
		return nil, storageFull()
	}
	// Say so now and not after half of the upload.
	if !s.bytes.Fits(now, in.Size, s.charges(now, in.Recipient, addr)...) {
		return nil, wire.RateLimited(time.Hour, "too many bytes for this recipient today")
	}
	id := make([]byte, keySize)
	_, _ = rand.Read(id) // never fails (crypto/rand)
	hash := sha256.Sum256(id)

	source := s.addrs.Key(now, in.Recipient, addr)
	if !s.open.add(source, string(hash[:]), now, now.Add(s.cfg.UnfinishedTTL), int(quota.Share(int64(s.cfg.MaxOpen)))) {
		return nil, wire.RateLimited(time.Hour, "too many unfinished uploads")
	}
	expires := now.Add(s.cfg.TTL)
	err := s.store.CreateAttachment(ctx, &db.Attachment{
		IDHash: hash[:], UserID: in.Recipient, Size: in.Size, WriteHash: in.WriteHash,
	}, now, now.Add(s.cfg.UnfinishedTTL), now.Add(-idleCounts), expires, s.cfg.MaxOpen, s.cfg.StoredBytes)
	if err != nil {
		s.open.done(string(hash[:]))
	}
	switch {
	case errors.Is(err, db.ErrNotFound):
		return nil, wire.Errorf(wire.CodeDeliveryRejected, "delivery rejected")
	case errors.Is(err, db.ErrQuota):
		return nil, wire.RateLimited(time.Hour, "the recipient's attachment quota is used up")
	case err != nil:
		return nil, err
	}
	return &wire.AttachmentCreated{
		V: wire.Version, ID: id, Parts: int(partCount(in.Size)), PartBytes: attachment.PartSize, ExpiresAt: expires.UnixMilli(),
	}, nil
}

// charges are the limits that received bytes count against.
func (s *Service) charges(now time.Time, userID, addr string) []quota.Charge {
	return []quota.Charge{
		{Key: userID, Limit: s.cfg.DayBytes},
		s.addrs.Charge(now, userID, addr, quota.Share(s.cfg.DayBytes)),
		s.addrs.Charge(now, "", addr, s.cfg.AddrDayBytes),
	}
}

// Handle is what a request carries to name an object.
type Handle struct {
	ID       []byte
	WriteKey []byte
}

// writable finds the object that a write key opens.
func (s *Service) writable(ctx context.Context, h Handle) (*db.Attachment, error) {
	if len(h.ID) != keySize || len(h.WriteKey) != keySize {
		return nil, notFound()
	}
	hash := sha256.Sum256(h.ID)
	a, err := s.store.Attachment(ctx, hash[:], s.now())
	if errors.Is(err, db.ErrNotFound) {
		return nil, notFound()
	}
	if err != nil {
		return nil, err
	}
	key := sha256.Sum256(h.WriteKey)
	if subtle.ConstantTimeCompare(key[:], a.WriteHash) != 1 {
		return nil, notFound()
	}
	return a, nil
}

// PutPart serves PUT /v2/attachments/parts/{n}. length is the announced length
// of body, or -1. start is called once the request is admitted and before the
// body is read.
func (s *Service) PutPart(ctx context.Context, addr string, h Handle, part, length int64, body io.Reader, start func()) error {
	a, err := s.writable(ctx, h)
	if err != nil {
		return err
	}
	if part < 0 || part >= partCount(a.Size) {
		return wire.Errorf(wire.CodeInvalidPayload, "the attachment has parts 0 to %d", partCount(a.Size)-1)
	}
	if a.Complete {
		return completed()
	}
	n := partLen(a.Size, part)
	if length >= 0 && length != n {
		return wire.Errorf(wire.CodeInvalidPayload, "part %d has %d bytes", part, n)
	}
	now := s.now()
	// Room is reserved before the bytes come, so that parts arriving at the same
	// time cannot exceed the limits together. What does not come is given back.
	charges := s.charges(now, a.UserID, addr)
	if !s.bytes.Take(now, n, charges...) {
		return wire.RateLimited(time.Hour, "too many bytes for this recipient today")
	}
	if !s.room.reserve(n, s.cfg.TotalBytes) {
		s.bytes.Return(s.now(), now, n, charges...)
		return storageFull()
	}
	defer s.room.release(n)
	start()
	tmp, got, err := s.files.receive(body, n)
	if err != nil {
		s.bytes.Return(s.now(), now, n-min(got, n), charges...)
		return receiveError(err, part, n)
	}
	// Gone if the part was placed.
	defer func() { _ = os.Remove(tmp) }()

	err = s.storePart(ctx, a, part, n, tmp)
	switch {
	case errors.Is(err, db.ErrNotFound):
		return notFound()
	case errors.Is(err, db.ErrConflict):
		return completed()
	case errors.Is(err, db.ErrQuota):
		return wire.RateLimited(time.Hour, "the recipient's attachment quota is used up")
	case noSpace(err):
		return storageFull()
	}
	return err
}

func (s *Service) storePart(ctx context.Context, a *db.Attachment, part, n int64, tmp string) error {
	lock := s.recipient(a.UserID)
	lock.Lock()
	defer lock.Unlock()
	return s.change(ctx, func(ctx context.Context) (int64, error) {
		return s.store.StorePart(ctx, a.IDHash, int(part), n, s.cfg.StoredBytes, s.now(), func() error {
			return s.files.place(tmp, a.IDHash, int(part))
		})
	})
}

func completed() error {
	return wire.Errorf(wire.CodeConflict, "the attachment is complete and does not change any more")
}

func noSpace(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

// receiveError tells a full or broken disk from a body that did not come.
func receiveError(err error, part, n int64) error {
	var onDisk *os.PathError
	switch {
	case errors.Is(err, errLength):
		return wire.Errorf(wire.CodeInvalidPayload, "part %d has %d bytes", part, n)
	case noSpace(err):
		return storageFull()
	case errors.As(err, &onDisk):
		return err
	}
	return wire.Errorf(wire.CodeInvalidPayload, "the part was not received completely")
}

// Parts serves GET /v2/attachments/parts.
func (s *Service) Parts(ctx context.Context, h Handle) (*wire.AttachmentParts, error) {
	a, err := s.writable(ctx, h)
	if err != nil {
		return nil, err
	}
	have, err := s.store.AttachmentParts(ctx, a.IDHash)
	if err != nil {
		return nil, err
	}
	if have == nil {
		have = []int{}
	}
	return &wire.AttachmentParts{V: wire.Version, Size: a.Size, Parts: int(partCount(a.Size)), Have: have, Complete: a.Complete}, nil
}

// Complete serves POST /v2/attachments/complete.
func (s *Service) Complete(ctx context.Context, h Handle) error {
	a, err := s.writable(ctx, h)
	if err != nil {
		return err
	}
	err = s.store.CompleteAttachment(ctx, a.IDHash, int(partCount(a.Size)), s.now())
	switch {
	case errors.Is(err, db.ErrNotFound):
		return notFound()
	case errors.Is(err, db.ErrIncomplete):
		return wire.Errorf(wire.CodeConflict, "parts are missing")
	case err != nil:
		return err
	}
	s.open.done(string(a.IDHash))
	return nil
}

// Delete serves DELETE /v2/attachments. It succeeds if the object is already
// gone, because the answer to the first try may have been lost.
func (s *Service) Delete(ctx context.Context, h Handle) error {
	if len(h.ID) != keySize || len(h.WriteKey) != keySize {
		return notFound()
	}
	hash := sha256.Sum256(h.ID)
	if _, err := s.store.Attachment(ctx, hash[:], s.now()); errors.Is(err, db.ErrNotFound) {
		return nil
	}
	a, err := s.writable(ctx, h)
	if err != nil {
		return err
	}
	return s.remove(ctx, a.IDHash)
}

func (s *Service) remove(ctx context.Context, idHash []byte) error {
	err := s.change(ctx, func(ctx context.Context) (int64, error) {
		freed, err := s.store.RemoveAttachment(ctx, idHash, func() error { return s.files.remove(idHash) })
		return -freed, err
	})
	if errors.Is(err, db.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	s.open.done(string(idHash))
	return nil
}

// Content is an object that is being downloaded.
type Content struct {
	io.ReadSeeker
	Close func()
}

// Open serves GET /v2/attachments. Unknown, unfinished and expired objects
// cannot be told apart.
func (s *Service) Open(ctx context.Context, id []byte) (*Content, error) {
	if len(id) != keySize {
		return nil, notFound()
	}
	hash := sha256.Sum256(id)
	a, err := s.store.Attachment(ctx, hash[:], s.now())
	if errors.Is(err, db.ErrNotFound) || err == nil && !a.Complete {
		return nil, notFound()
	}
	if err != nil {
		return nil, err
	}
	r := s.files.open(a.IDHash, a.Size)
	return &Content{ReadSeeker: r, Close: r.Close}, nil
}

// Sweep removes the files of objects that the database does not know, as after
// a crash or when an older backup of the database was restored.
func (s *Service) Sweep(ctx context.Context) error {
	return s.files.each(500, func(hashes [][]byte) error {
		// An object has its row before it has files.
		unknown, err := s.store.UnknownAttachments(ctx, hashes)
		for _, h := range unknown {
			if err := s.files.remove(h); err != nil {
				slog.Warn("remove a stray attachment", "error", err)
			}
		}
		return err
	})
}

// Cleanup removes expired and abandoned objects.
func (s *Service) Cleanup(ctx context.Context) error {
	const batch = 100
	var last []byte
	for {
		dead, err := s.store.DeadAttachments(ctx, s.now(), last, batch)
		if err != nil {
			return err
		}
		for _, h := range dead {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := s.remove(ctx, h); err != nil {
				slog.Warn("remove an expired attachment", "error", err)
			}
		}
		if len(dead) < batch {
			return s.recount(ctx)
		}
		last = dead[batch-1]
	}
}

// openUploads counts unfinished uploads per source, in memory, so that one
// address cannot take all of a recipient's slots.
type openUploads struct {
	mu      sync.Mutex
	objects map[string]openUpload
	sources map[string]int
}

type openUpload struct {
	source string
	until  time.Time
}

func (o *openUploads) add(source, object string, now, until time.Time, limit int) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.objects == nil {
		o.objects, o.sources = map[string]openUpload{}, map[string]int{}
	}
	if o.sources[source] >= limit {
		for id, u := range o.objects {
			if now.After(u.until) {
				o.drop(id)
			}
		}
		if o.sources[source] >= limit {
			return false
		}
	}
	o.objects[object] = openUpload{source, until}
	o.sources[source]++
	return true
}

func (o *openUploads) done(object string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.drop(object)
}

func (o *openUploads) drop(object string) {
	u, ok := o.objects[object]
	if !ok {
		return
	}
	delete(o.objects, object)
	o.sources[u.source]--
	if o.sources[u.source] <= 0 {
		delete(o.sources, u.source)
	}
}
