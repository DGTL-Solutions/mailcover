package main

import (
	"testing"
	"time"
)

func TestPullPerSender(t *testing.T) {
	db, _ := newTestDB(t)
	s := &Server{Boxes: &Boxes{Dir: t.TempDir(), DB: db, Cap: 1 << 30}, PullPerIP: 10 << 10}
	s.init()
	box := pullBox([32]byte{1})
	s.Boxes.Sync(box, pullKey(), uint32(time.Now().Unix()/86400))
	target := pullPrefix + box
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
