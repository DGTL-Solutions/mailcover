package smtpd

import (
	"testing"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/pull"
	"github.com/DGTL-Solutions/mailcover/internal/store"
	"github.com/DGTL-Solutions/mailcover/internal/testutil"
)

func TestPullPerSender(t *testing.T) {
	db, _ := testutil.NewTestDB(t)
	s := &Server{Boxes: &pull.Boxes{Dir: t.TempDir(), DB: db, Cap: 1 << 30}, PullPerIP: 10 << 10}
	s.init()
	box := store.PullBox([32]byte{1})
	s.Boxes.Sync(box, testutil.PullKey(), uint32(time.Now().Unix()/86400))
	target := store.PullPrefix + box
	for i := range 3 {
		if c, _ := s.store("192.0.2.1", target, make([]byte, 3000)); c != 250 {
			t.Fatalf("%d: %d", i, c)
		}
	}
	if c, _ := s.store("192.0.2.1", target, make([]byte, 3000)); c != 451 {
		t.Fatalf("over the limit: %d", c)
	}
	if c, _ := s.store("198.51.100.1", target, make([]byte, 3000)); c != 250 {
		t.Fatalf("other sender: %d", c)
	}
}
