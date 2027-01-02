package journal_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/journal"
	"github.com/quietly-messenger/quietly-server/internal/testkit"
)

// Waiters share a run of Flush, so a slow database does not make a queue.
func TestManyFlushesAtOnce(t *testing.T) {
	t.Parallel()
	pool := testkit.Pool(t)
	j, err := journal.Open(t.Context(), db.New(pool), filepath.Join(t.TempDir(), "journal"),
		func(context.Context, *journal.Entry) (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.Close)
	if _, err := pool.Exec(t.Context(), `
		CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.3); RETURN NULL; END $$;
		CREATE TRIGGER slow AFTER DELETE ON journal_outbox FOR EACH STATEMENT EXECUTE FUNCTION slow()`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := pool.Exec(t.Context(), `INSERT INTO journal_outbox (user_id, entry) VALUES (gen_random_uuid(), '{}')`); err != nil {
				t.Error(err)
			}
			if err := j.Flush(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("it took %v", d)
	}
	var left int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM journal_outbox`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d entries are left, %v", left, err)
	}
}
