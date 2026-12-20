package limits

import (
	"sync"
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
