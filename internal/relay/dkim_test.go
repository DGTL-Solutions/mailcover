package relay

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/dkim"
	"github.com/DGTL-Solutions/mailcover/internal/testutil"
)

func TestDKIMTempDNS(t *testing.T) {
	to := "x-abc@mailcover.test"
	msg := testutil.SignedMail(t, "alice@example.com", to, "mailcover code")
	down := func(_ context.Context, name string) ([]string, error) {
		return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}
	if _, err := dkim.CheckSignedMail(context.Background(), []byte(msg), to, "mailcover code", time.Now(), down); !errors.Is(err, dkim.ErrTemp) {
		t.Fatalf("SERVFAIL: %v", err)
	}
	gone := func(_ context.Context, name string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	if _, err := dkim.CheckSignedMail(context.Background(), []byte(msg), to, "mailcover code", time.Now(), gone); err == nil || errors.Is(err, dkim.ErrTemp) {
		t.Fatalf("NXDOMAIN: %v", err)
	}
	// RetryTXT: two errors first, then the answer from the warm cache
	n := 0
	flaky := RetryTXT(func(ctx context.Context, name string) ([]string, error) {
		if n++; n < 3 {
			return nil, &net.DNSError{Err: "i/o timeout", Name: name, IsTimeout: true}
		}
		return testutil.DKIMLookup(ctx, name)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := dkim.CheckSignedMail(ctx, []byte(msg), to, "mailcover code", time.Now(), flaky); err != nil || n != 3 {
		t.Fatalf("retry: %v after %d", err, n)
	}
	// NXDOMAIN is not retried
	n = 0
	once := RetryTXT(func(_ context.Context, name string) ([]string, error) { n++; return gone(nil, name) })
	if _, err := once(ctx, "x"); err == nil || n != 1 {
		t.Fatalf("nxdomain retried: %d", n)
	}
}
