package httpapi_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/settings"
	"github.com/quietly-messenger/quietly-server/internal/testkit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// filesOf returns the files below a directory, without the directory names.
func filesOf(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, strings.TrimPrefix(p, dir))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestUploadAndDownload(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")

	for _, size := range []int{0, 300_000, 1_500_000} {
		object := testkit.Object(t, size)
		u := testkit.Uploaded(t, bob, object)
		r := u.Get(t, "").Want(t, 200, "")
		if !bytes.Equal(r.Body, object) {
			t.Fatalf("size %d: another object came back", size)
		}
		if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Content-Type") != "application/octet-stream" {
			t.Errorf("headers %v", r.Header)
		}
		if ttl := time.Until(time.UnixMilli(u.ExpiresAt)); ttl < 44*24*time.Hour || ttl > 45*24*time.Hour {
			t.Errorf("expires in %v", ttl)
		}
	}
	// Nothing on disk or in the database gives the right to download.
	u := testkit.Uploaded(t, bob, testkit.Object(t, 1))
	for _, f := range filesOf(t, s.Files) {
		if strings.Contains(f, hex.EncodeToString(u.ID)) {
			t.Error("a file is named by the object id")
		}
	}
	if s.Count(t, `SELECT count(*) FROM attachments a WHERE a::text LIKE '%' || encode($1::bytea, 'hex') || '%'`, u.ID) != 0 {
		t.Error("the database has the object id")
	}
}

func TestDownloadRanges(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	object := testkit.Object(t, 1_300_000)
	u := testkit.Uploaded(t, bob, object)
	const part = 512 << 10
	for _, r := range [][2]int{{0, 0}, {part - 1, part}, {100, 2*part + 100}, {part, 2*part - 1}, {len(object) - 1, len(object) - 1}} {
		got := u.Get(t, fmt.Sprintf("%d-%d", r[0], r[1])).Want(t, 206, "")
		if !bytes.Equal(got.Body, object[r[0]:r[1]+1]) {
			t.Errorf("range %v: wrong bytes", r)
		}
	}
	if got := u.Get(t, fmt.Sprintf("%d-", part+7)).Want(t, 206, ""); !bytes.Equal(got.Body, object[part+7:]) {
		t.Error("open range: wrong bytes")
	}
	if got := u.Get(t, fmt.Sprintf("%d-", len(object))); got.Status != http.StatusRequestedRangeNotSatisfiable {
		t.Errorf("range behind the end: %d", got.Status)
	}
}

// The connection breaks in the middle of a part, and the sender continues
// later with what is missing.
func TestInterruptedUpload(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	u := testkit.NewUpload(s.URL, testkit.Object(t, 1_300_000))
	u.Create(t, bob, bob.Acc.Contact).Want(t, 201, "")
	u.Put(t, 2, u.Part(2)).Want(t, 204, "")
	u.Put(t, 0, u.Part(0)).Want(t, 204, "")

	c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", strings.TrimPrefix(s.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(c, "PUT /v2/attachments/parts/1 HTTP/1.1\r\nHost: x\r\nX-Quietly-Object: %s\r\nX-Quietly-Write-Key: %s\r\nContent-Length: %d\r\n\r\n",
		wire.EncodeBytes(u.ID), wire.EncodeBytes(u.WriteKey), len(u.Part(1)))
	_, _ = c.Write(u.Part(1)[:100_000])
	_ = c.Close()

	st := u.State(t)
	if !slices.Equal(st.Have, []int{0, 2}) || st.Parts != 3 || st.Complete || st.Size != int64(len(u.Object)) {
		t.Fatalf("state %+v", st)
	}
	u.Get(t, "").Want(t, 404, wire.CodeNotFound)
	u.Call(t, http.MethodPost, "/complete", nil).Want(t, 409, wire.CodeConflict)

	// Until completion, a repeated part replaces the first one.
	u.Put(t, 1, testkit.Random(len(u.Part(1)))).Want(t, 204, "")
	u.Put(t, 1, u.Part(1)).Want(t, 204, "")
	u.Call(t, http.MethodPost, "/complete", nil).Want(t, 204, "")
	u.Call(t, http.MethodPost, "/complete", nil).Want(t, 204, "")
	u.Put(t, 1, u.Part(1)).Want(t, 409, wire.CodeConflict)
	if !bytes.Equal(u.Get(t, "").Want(t, 200, "").Body, u.Object) {
		t.Error("another object came back")
	}
	if n := s.Count(t, `SELECT stored FROM attachments`); n != len(u.Object) {
		t.Errorf("%d bytes counted, want %d", n, len(u.Object))
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(filesOf(t, filepath.Join(s.Files, "tmp"))) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the broken part was left behind")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCreateAttachmentRefusals(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	eve := testkit.Register(t, s.URL, "eve")
	object := testkit.Object(t, 10)

	// Strangers cannot send attachments (§11), and every refusal is the same.
	for name, token := range map[string][]byte{
		"intro token": bob.Acc.IntroToken, "another's token": eve.Acc.Contact, "hash": testkit.Hash(bob.Acc.Contact), "none": nil,
	} {
		r := testkit.NewUpload(s.URL, object).Create(t, bob, token)
		if r.Status != 403 || r.Code() != wire.CodeDeliveryRejected {
			t.Errorf("%s: %d %s", name, r.Status, r.Code())
		}
	}
	unknown, _ := testkit.NewAccount(t, s.URL, "nobody")
	testkit.NewUpload(s.URL, object).Create(t, unknown, unknown.Acc.Contact).Want(t, 403, wire.CodeDeliveryRejected)

	// Padding is enforced here as well.
	testkit.NewUpload(s.URL, object[:len(object)-1]).Create(t, bob, bob.Acc.Contact).Want(t, 400, wire.CodeInvalidPayload)
	testkit.NewUpload(s.URL, nil).Create(t, bob, bob.Acc.Contact).Want(t, 400, wire.CodeInvalidPayload)
	testkit.NewUpload(s.URL, make([]byte, 100<<20+1)).Create(t, bob, bob.Acc.Contact).Want(t, 413, wire.CodePayloadTooLarge)
}

func TestPartRefusals(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	u := testkit.NewUpload(s.URL, testkit.Object(t, 600_000))
	u.Create(t, bob, bob.Acc.Contact).Want(t, 201, "")

	u.Put(t, 0, u.Part(0)[1:]).Want(t, 400, wire.CodeInvalidPayload)
	u.Put(t, 1, append(slices.Clone(u.Part(1)), 0)).Want(t, 400, wire.CodeInvalidPayload)
	u.Put(t, 2, u.Part(1)).Want(t, 400, wire.CodeInvalidPayload)
	u.Call(t, http.MethodPut, "/parts/00", u.Part(0)).Want(t, 400, wire.CodeInvalidPayload)
	u.Call(t, http.MethodPut, "/parts/-1", u.Part(0)).Want(t, 400, wire.CodeInvalidPayload)
	if st := u.State(t); len(st.Have) != 0 {
		t.Errorf("parts %v were stored", st.Have)
	}

	// Who may only download cannot write, and learns nothing about the object.
	reader := *u
	reader.WriteKey = testkit.Random(32)
	reader.Put(t, 0, u.Part(0)).Want(t, 404, wire.CodeNotFound)
	reader.Call(t, http.MethodGet, "/parts", nil).Want(t, 404, wire.CodeNotFound)
	reader.Call(t, http.MethodPost, "/complete", nil).Want(t, 404, wire.CodeNotFound)
	reader.Call(t, http.MethodDelete, "", nil).Want(t, 404, wire.CodeNotFound)

	// Unknown, unfinished and malformed look the same to a downloader.
	unfinished := u.Get(t, "").Want(t, 404, wire.CodeNotFound)
	other := *u
	other.ID = testkit.Random(32)
	if r := other.Get(t, "").Want(t, 404, wire.CodeNotFound); !bytes.Equal(r.Body, unfinished.Body) {
		t.Errorf("unknown: %s, unfinished: %s", r.Body, unfinished.Body)
	}
	other.ID = nil
	other.Get(t, "").Want(t, 404, wire.CodeNotFound)
}

func TestDeleteAttachment(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	u := testkit.Uploaded(t, bob, testkit.Object(t, 600_000))
	u.Call(t, http.MethodDelete, "", nil).Want(t, 204, "")
	u.Call(t, http.MethodDelete, "", nil).Want(t, 204, "")
	u.Get(t, "").Want(t, 404, wire.CodeNotFound)
	if f := filesOf(t, s.Files); len(f) != 0 {
		t.Errorf("files left: %v", f)
	}
	if s.Count(t, `SELECT count(*) FROM attachments`)+s.Count(t, `SELECT count(*) FROM attachment_parts`) != 0 {
		t.Error("rows left")
	}
}

// A part that arrives while the object is being completed must not change what
// a downloader already saw.
func TestPartsRaceWithCompletion(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	for range 10 {
		u := testkit.NewUpload(s.URL, testkit.Object(t, 10))
		u.Create(t, bob, bob.Acc.Contact).Want(t, 201, "")
		u.Put(t, 0, u.Part(0)).Want(t, 204, "")
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() { u.Put(t, 0, testkit.Random(len(u.Object))) })
		}
		u.Call(t, http.MethodPost, "/complete", nil).Want(t, 204, "")
		first := u.Get(t, "").Want(t, 200, "")
		wg.Wait()
		if !bytes.Equal(u.Get(t, "").Body, first.Body) {
			t.Fatal("a complete object changed")
		}
	}
}

func TestAttachmentQuotas(t *testing.T) {
	t.Parallel()
	const mb = 1 << 20
	s := testkit.Start(t, func(c *settings.Settings) {
		behindProxy(c)
		c.AttachmentDayBytes = 8 * mb
		c.AttachmentLiveBytes = 5 * mb
		c.AttachmentAddrBytes = 3 * mb
		c.AttachmentAllBytes = 7 * mb
	})
	bob := testkit.Register(t, s.URL, "bob")
	eve := testkit.Register(t, s.URL, "eve")
	object := testkit.Object(t, mb-100_000) // two parts, just below 1 MB
	send := func(to *testkit.Device, source string) *testkit.Response {
		u := testkit.NewUpload(s.URL, object)
		u.Source = source
		if r := u.Create(t, to, to.Acc.Contact); r.Status != 201 {
			return r
		}
		for n := range u.Parts {
			if r := u.Put(t, n, u.Part(n)); r.Status != 204 {
				return r
			}
		}
		return u.Call(t, http.MethodPost, "/complete", nil)
	}
	// One address gets a quarter of a recipient's day: 2 MB.
	send(bob, "198.51.100.1").Want(t, 204, "")
	send(bob, "198.51.100.1").Want(t, 204, "")
	if r := send(bob, "198.51.100.1").Want(t, 429, wire.CodeRateLimited); r.Header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	// Over all recipients it has 3 MB.
	send(eve, "198.51.100.1").Want(t, 204, "")
	send(eve, "198.51.100.1").Want(t, 429, wire.CodeRateLimited)
	// The recipient has room for 5 MB at once.
	send(bob, "198.51.100.2").Want(t, 204, "")
	send(bob, "198.51.100.2").Want(t, 204, "")
	send(bob, "198.51.100.3").Want(t, 204, "")
	send(bob, "198.51.100.3").Want(t, 429, wire.CodeRateLimited)
	// The server has room for 7 MB.
	send(eve, "198.51.100.4").Want(t, 204, "")
	send(eve, "198.51.100.4").Want(t, 507, wire.CodeStorageFull)
	// Ordinary messages go on.
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	if s.Count(t, `SELECT count(*) FROM attachments a WHERE a::text LIKE '%198.51%'`) != 0 {
		t.Error("an address is stored with an object")
	}
}

func TestUnfinishedUploadsAreLimited(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, behindProxy)
	bob := testkit.Register(t, s.URL, "bob")
	object := testkit.Object(t, 1)
	create := func(source string) (*testkit.Upload, *testkit.Response) {
		u := testkit.NewUpload(s.URL, object)
		u.Source = source
		r := u.Create(t, bob, bob.Acc.Contact)
		return u, r
	}
	var first *testkit.Upload
	for i := range 10 {
		u, r := create("198.51.100.1")
		r.Want(t, 201, "")
		if i == 0 {
			first = u
		}
	}
	_, r := create("198.51.100.1")
	r.Want(t, 429, wire.CodeRateLimited)
	// Finishing or giving up one makes room.
	first.Put(t, 0, first.Part(0)).Want(t, 204, "")
	first.Call(t, http.MethodPost, "/complete", nil).Want(t, 204, "")
	u, r := create("198.51.100.1")
	r.Want(t, 201, "")
	u.Call(t, http.MethodDelete, "", nil).Want(t, 204, "")
	_, r = create("198.51.100.1")
	r.Want(t, 201, "")
	// Four addresses can take all forty places.
	for a := 2; a <= 4; a++ {
		for range 10 {
			_, r := create(fmt.Sprintf("198.51.100.%d", a))
			r.Want(t, 201, "")
		}
	}
	_, r = create("198.51.100.5")
	r.Want(t, 429, wire.CodeRateLimited)
}

func TestAttachmentExpiry(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	old := testkit.Uploaded(t, bob, testkit.Object(t, 1))
	abandoned := testkit.NewUpload(s.URL, testkit.Object(t, 1))
	abandoned.Create(t, bob, bob.Acc.Contact).Want(t, 201, "")
	abandoned.Put(t, 0, abandoned.Part(0)).Want(t, 204, "")
	s.Exec(t, `UPDATE attachments SET upload_until = upload_until - interval '25 hours'`)
	kept := testkit.Uploaded(t, bob, testkit.Object(t, 1))

	// A finished object does not care for the limit of uploads.
	old.Get(t, "").Want(t, 200, "")
	abandoned.Put(t, 0, abandoned.Part(0)).Want(t, 404, wire.CodeNotFound)
	s.Exec(t, `UPDATE attachments SET expires_at = now() WHERE id_hash = $1`, testkit.Hash(old.ID))
	old.Get(t, "").Want(t, 404, wire.CodeNotFound)

	if err := s.Home.Tidy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := s.Count(t, `SELECT count(*) FROM attachments`); n != 1 {
		t.Errorf("%d rows left, want 1", n)
	}
	if f := filesOf(t, s.Files); len(f) != 1 || !strings.Contains(f[0], hex.EncodeToString(testkit.Hash(kept.ID))) {
		t.Errorf("files left: %v", f)
	}
}

func TestDeletedAccountTakesItsAttachments(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	u := testkit.Uploaded(t, bob, testkit.Object(t, 1))
	bob.DeleteAccount().Want(t, 204, "")
	u.Get(t, "").Want(t, 404, wire.CodeNotFound)
	if err := s.Home.Tidy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f := filesOf(t, s.Files); len(f) != 0 {
		t.Errorf("files left: %v", f)
	}
}

// Files without a row, as after restoring an older backup of the database, go
// away at the next start.
func TestStrayFilesAreRemoved(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	kept := testkit.Uploaded(t, bob, testkit.Object(t, 1))
	lost := testkit.Uploaded(t, bob, testkit.Object(t, 1))
	s.Exec(t, `DELETE FROM attachments WHERE id_hash = $1`, testkit.Hash(lost.ID))
	if err := os.WriteFile(filepath.Join(s.Files, "objects", "00", "README"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Home.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(5 * time.Second)
	for len(filesOf(t, s.Files)) != 2 { // the object and the file that is not ours
		if time.Now().After(deadline) {
			t.Fatalf("files left: %v", filesOf(t, s.Files))
		}
		time.Sleep(10 * time.Millisecond)
	}
	kept.Get(t, "").Want(t, 200, "")
}

// A large upload does not use up the allowance for ordinary requests.
func TestPartsAreNotOrdinaryRequests(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.RequestsPerMinute = 20 })
	bob := testkit.Register(t, s.URL, "bob")
	u := testkit.NewUpload(s.URL, testkit.Object(t, 1))
	u.Create(t, bob, bob.Acc.Contact).Want(t, 201, "")
	for range 40 {
		u.Put(t, 0, u.Part(0)).Want(t, 204, "")
	}
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
}
