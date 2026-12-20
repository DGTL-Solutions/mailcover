// Package testutil has helpers shared by tests of several packages. Only tests import it.
package testutil

import (
	"crypto/rand"
	"testing"

	"github.com/DGTL-Solutions/mailcover/internal/store"
)

// NewTestDB creates a fresh mailcover.bin in a temporary directory and returns it with its owner key.
func NewTestDB(t *testing.T) (*store.DB, []byte) {
	t.Helper()
	dir := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	if err := store.CreateDB(dir, key); err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, key
}

// UsedAccts counts used slots in the account area (account and key records).
func UsedAccts(db *store.DB) int { _, n, _, _ := db.Stats(); return n }
