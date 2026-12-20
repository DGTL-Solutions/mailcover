package limits

import (
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Parallel callers never get more than max between them.
func TestTakeParallel(t *testing.T) {
	w := NewWindow(time.Hour)
	var mu sync.Mutex
	var wg sync.WaitGroup
	got := 0
	for range 500 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w.Take("k", 20) {
				mu.Lock()
				got++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if got != 20 || w.Peek("k") != 20 {
		t.Fatalf("took %d, counter %d", got, w.Peek("k"))
	}
	if w.Take("other", 0) {
		t.Fatal("max 0 took one")
	}
}

var errRefused = errors.New("refused")

func TestAliasBudgets(t *testing.T) {
	w := NewWindow(24 * time.Hour)
	var acct [32]byte
	fail := func() (string, error) { return "", errRefused }
	success := func() (string, error) { return "alias", nil }
	for range 60 {
		if _, err := w.NewAlias(API, acct, fail); err != errRefused {
			t.Fatal(err)
		}
	}
	if _, err := w.NewAlias(API, acct, success); err != ErrAttemptLimit {
		t.Fatal(err)
	}
	for range 20 {
		if _, err := w.NewAlias(SSH, acct, success); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.NewAlias(SSH, acct, success); err != ErrAliasLimit {
		t.Fatal(err)
	}
}

func TestParallelAliasReservations(t *testing.T) {
	w := NewWindow(24 * time.Hour)
	var wg sync.WaitGroup
	var made atomic.Int32
	for i := range 80 {
		wg.Go(func() {
			source := SSH
			if i%2 == 0 {
				source = API
			}
			_, err := w.NewAlias(source, [32]byte{}, func() (string, error) { made.Add(1); return "alias", nil })
			if err != nil && err != ErrAliasLimit {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if made.Load() != 20 {
		t.Fatalf("made %d", made.Load())
	}
}

func TestLateAliasRefund(t *testing.T) {
	w := NewWindow(time.Hour)
	var acct [32]byte
	_, err := w.NewAlias(API, acct, func() (string, error) {
		// Simulate a rollover while creation is pending.
		w.cur++
		w.n = map[[32]byte]int{sha256.Sum256([]byte("new:" + string(acct[:]))): 1}
		return "", errRefused
	})
	if err != errRefused || w.n[sha256.Sum256([]byte("new:"+string(acct[:])))] != 1 {
		t.Fatal("refunded a different day")
	}
}
