package sshd

import (
	"archive/tar"
	"bytes"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/DGTL-Solutions/mailcover/internal/agecrypt"
	"github.com/DGTL-Solutions/mailcover/internal/pay"
	"github.com/DGTL-Solutions/mailcover/internal/pull"
	"github.com/DGTL-Solutions/mailcover/internal/store"
	"github.com/DGTL-Solutions/mailcover/internal/testutil"
)

func untar(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name], _ = io.ReadAll(tr)
	}
}

func TestFlowPull(t *testing.T) {
	f := newFlow(t)
	me := testutil.NewDevice()

	f.fails(me, "new --pull", "no account")
	out := f.must(me, "buy pull")
	v := regexp.MustCompile(`p-[a-z2-7]{26}`).FindString(out)
	if v == "" || !strings.Contains(out, "0.09 XMR") {
		t.Fatal(out)
	}
	f.pay(v, 90_000_000_000, 980)
	if out := f.must(me, "redeem "+v); !strings.Contains(out, "credits: 20") || !strings.Contains(out, "pull until") {
		t.Fatal(out)
	}
	alias := f.newAlias(me, "new --pull")
	if c := f.mail("shop@shop.example", alias, "Subject: secret\n\nthe content\n"); c != 250 {
		t.Fatalf("pull mail: %d", c)
	}
	if out := f.must(me, "status"); !strings.Contains(out, "1 waiting") || !strings.Contains(out, "credits:   19") {
		t.Fatal(out)
	}

	// Only ciphertext on disk
	filepath.Walk(f.boxes.Dir, func(p string, _ os.FileInfo, _ error) error {
		if b, err := os.ReadFile(p); err == nil && (bytes.Contains(b, []byte("the content")) || bytes.Contains(b, []byte("shop.example"))) {
			t.Fatalf("plaintext in %s", p)
		}
		return nil
	})

	// A second device of the same account fetches, only the pull key can decrypt
	code := regexp.MustCompile(`link ([a-z2-7]{13})`).FindStringSubmatch(f.must(me, "link"))
	phone := testutil.NewDevice()
	f.must(phone, "link "+code[1])
	raw, _ := f.raw(phone, "pull")
	files := untar(t, raw)
	if len(files) != 1 {
		t.Fatalf("%d files", len(files))
	}
	var id string
	for name, ct := range files {
		id = strings.TrimSuffix(name, ".age")
		if _, err := agecrypt.Decrypt(phone.Priv, ct); err == nil {
			t.Fatal("wrong key decrypted")
		}
		pt, err := agecrypt.Decrypt(me.Priv, ct)
		if err != nil || !bytes.Contains(pt, []byte("the content")) || !bytes.Contains(pt, []byte("X-Mailcover-Alias: "+alias)) {
			t.Fatalf("%v %q", err, pt)
		}
	}
	// Strangers can neither fetch nor delete
	f.fails(testutil.NewDevice(), "pull", "no account")
	f.fails(testutil.NewDevice(), "ack "+id, "no account")
	if out := f.must(me, "ack "+id+" ../../etc/passwd zz"); !strings.Contains(out, "deleted 1") {
		t.Fatal(out)
	}
	if raw, _ := f.raw(me, "pull"); len(untar(t, raw)) != 0 {
		t.Fatal("still there after ack")
	}

	// An account with forwarding but without pull cannot create pull aliases and cannot fetch
	other := testutil.NewDevice()
	f.must(other, "redeem "+pay.SignAdminVoucher(f.adminKey, 2, time.Now().AddDate(0, 0, 1)))
	f.fails(other, "new --pull", "pull is not active")
	f.fails(other, "pull", "pull is not active")
	f.fails(other, "off "+alias, "unknown alias")

	// off deletes the pull alias
	f.must(me, "off "+alias)
	if c := f.mail("shop@shop.example", alias, "Subject: x\n\ny\n"); c != 550 {
		t.Fatalf("after off: %d", c)
	}

	// If the device with the pull key is revoked, it can no longer reach the mail and new mail
	// waits at the sender until another device runs pullkey.
	alias2 := f.newAlias(phone, "new --pull")
	if out := f.must(phone, "revoke 1"); !strings.Contains(out, "pull key") {
		t.Fatal(out)
	}
	if c := f.mail("shop@shop.example", alias2, "Subject: x\n\ny\n"); c != 450 {
		t.Fatalf("without pull key: %d", c)
	}
	f.fails(me, "pull", "no account")
	f.must(phone, "pullkey")
	if c := f.mail("shop@shop.example", alias2, "Subject: new\n\nfor the phone\n"); c != 250 {
		t.Fatalf("after pullkey: %d", c)
	}
	raw, _ = f.raw(phone, "pull")
	for _, ct := range untar(t, raw) {
		if pt, err := agecrypt.Decrypt(phone.Priv, ct); err != nil || !bytes.Contains(pt, []byte("for the phone")) {
			t.Fatalf("%v %q", err, pt)
		}
	}
}

// pullAccount creates an account with pull and puts a mail of size bytes into its mailbox.
func pullAccount(f *flow, height uint64, size int) testutil.Device {
	f.t.Helper()
	dev := testutil.NewDevice()
	v := regexp.MustCompile(`p-[a-z2-7]{26}`).FindString(f.must(dev, "buy pull"))
	f.pay(v, 90_000_000_000, height)
	f.must(dev, "redeem "+v)
	s, err := f.db.Whoami(dev.Signer.PublicKey().Marshal())
	if err != nil || !s.Has {
		f.t.Fatal(err)
	}
	if err := f.boxes.Store(store.PullBox(s.Acct), make([]byte, size), time.Now()); err != nil {
		f.t.Fatal(err)
	}
	return dev
}

// startPull starts pull and returns stdout without reading it. done is closed when the session ends.
func startPull(f *flow, dev testutil.Device) (io.Reader, <-chan error) {
	f.t.Helper()
	c, err := ssh.Dial("tcp", f.sshAddr, &ssh.ClientConfig{
		User: "any", Auth: []ssh.AuthMethod{ssh.PublicKeys(dev.Signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { c.Close() })
	s, _ := c.NewSession()
	out, _ := s.StdoutPipe()
	if err := s.Start("pull"); err != nil {
		f.t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	return out, done
}

func waitRunning(t *testing.T, b *pull.Boxes, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); b.Running() != n; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d fetches instead of %d", b.Running(), n)
		}
	}
}

func shortPull(t *testing.T, idle, max time.Duration) {
	oi, om := pull.IdleTimeout.Load(), pull.MaxDuration.Load()
	pull.IdleTimeout.Store(int64(idle))
	pull.MaxDuration.Store(int64(max))
	t.Cleanup(func() { pull.IdleTimeout.Store(oi); pull.MaxDuration.Store(om) })
}

// A client that does not read holds none of the shared fetch slots: after pull.IdleTimeout without progress
// the connection is closed and other mailboxes get their turn.
func TestPullStalledClientFreesSlot(t *testing.T) {
	shortPull(t, time.Second, time.Minute)
	f := newFlow(t)
	other := pullAccount(f, 990, 1000)
	// More than the SSH window (2 MiB): the server gets stuck writing
	var devs []testutil.Device
	for i := range pull.MaxPulls {
		devs = append(devs, pullAccount(f, uint64(980+i), 3<<20))
	}
	var stalled []<-chan error
	for _, dev := range devs {
		_, done := startPull(f, dev)
		stalled = append(stalled, done)
	}
	waitRunning(t, f.boxes, pull.MaxPulls)
	f.fails(other, "pull", pull.ErrBusy.Error())

	start := time.Now()
	for _, done := range stalled {
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("stalled fetch ended without error")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("stalled fetch keeps its slot")
		}
	}
	waitRunning(t, f.boxes, 0)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("slot only freed after %v", d)
	}
	if raw, _ := f.raw(other, "pull"); len(untar(t, raw)) != 1 {
		t.Fatal("other mailbox does not get its mail")
	}
}

// A client that reads slowly but steadily is not cut off, even if one mail takes longer than pull.IdleTimeout.
func TestPullSlowReaderFinishes(t *testing.T) {
	shortPull(t, 300*time.Millisecond, time.Minute)
	f := newFlow(t)
	out, done := startPull(f, pullAccount(f, 980, 3<<20))
	// About 1.6 MB/s: until the server is rid of the mail (1 MB beyond the window) about 0.6 s pass
	var got bytes.Buffer
	buf := make([]byte, 32<<10)
	start := time.Now()
	for {
		n, err := out.Read(buf)
		got.Write(buf[:n])
		if err != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := <-done; err != nil {
		t.Fatalf("cut off after %v: %v", time.Since(start), err)
	}
	if time.Since(start) < time.Second {
		t.Fatal("read too fast, tests nothing")
	}
	files := untar(t, got.Bytes())
	if len(files) != 1 {
		t.Fatalf("%d files", len(files))
	}
}

// Even a client that reads steadily gets at most pull.MaxDuration.
func TestPullMax(t *testing.T) {
	shortPull(t, time.Minute, 500*time.Millisecond)
	f := newFlow(t)
	out, done := startPull(f, pullAccount(f, 980, 3<<20))
	buf := make([]byte, 16<<10)
	for {
		if _, err := out.Read(buf); err != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := <-done; err == nil {
		t.Fatal("fetch ran past pullMax")
	}
}

// A pull year bought through Apple, and push registration: only the device with the pull key, sealed in the
// mailbox, gone when the key moves.
func TestFlowPullAppleAndPush(t *testing.T) {
	f := newFlow(t)
	me, other := testutil.NewDevice(), testutil.NewDevice()
	stored := make(chan string, 8)
	f.boxes.OnStore = func(dir string) { stored <- dir }
	now := time.Now()
	year := func(id string) string {
		return f.apple.Sign(t, map[string]any{"transactionId": id, "bundleId": "de.mailcover.app", "productId": "de.mailcover.app.pull1y",
			"purchaseDate": now.Add(-time.Minute).UnixMilli(), "type": "Non-Renewing Subscription", "environment": "Production"})
	}
	jws := year("3000000001")
	if out := f.must(me, "redeem-apple "+jws); !strings.Contains(out, "credits: 20") || !strings.Contains(out, "pull until") {
		t.Fatal(out)
	}
	f.fails(me, "redeem-apple "+jws, "already redeemed")
	f.fails(other, "redeem-apple "+jws, "already redeemed")
	until := time.Now().AddDate(0, 0, pull.Days).UTC().Format("2006-01-02")
	if out := f.must(me, "status"); !strings.Contains(out, "until "+until) || !strings.Contains(out, "this device holds the pull key") {
		t.Fatal(out)
	}
	// A second year adds up
	f.must(me, "redeem-apple "+year("3000000002"))
	if out := f.must(me, "status"); !strings.Contains(out, "credits:   40") ||
		!strings.Contains(out, time.Now().AddDate(0, 0, 2*pull.Days).UTC().Format("2006-01-02")) {
		t.Fatal(out)
	}

	s, _ := f.db.Whoami(me.Signer.PublicKey().Marshal())
	box := store.PullBox(s.Acct)
	dir := f.db.BoxDir(box)
	token := strings.Repeat("ab", 32)
	f.fails(me, "push zz", "not a valid device token")
	f.fails(me, "push "+strings.Repeat("ab", pull.MaxPushToken+1), "not a valid device token")
	f.fails(me, "push "+token+" production", "") // unknown second word: not the push command
	f.must(me, "push "+token)
	if p, ok := f.boxes.PushFor(dir, time.Now()); !ok || hex.EncodeToString(p.Token) != token || p.Sandbox {
		t.Fatalf("%+v %v", p, ok)
	}
	f.must(me, "push "+token+" sandbox")
	if p, ok := f.boxes.PushFor(dir, time.Now()); !ok || !p.Sandbox {
		t.Fatal("sandbox not kept")
	}
	// The token is not on disk in the clear
	raw, err := os.ReadFile(filepath.Join(f.boxes.Dir, dir, "push"))
	if err != nil || strings.Contains(hex.EncodeToString(raw), token) {
		t.Fatal("token readable on disk")
	}

	// Mail arrives: the notifier hears of the mailbox, nothing else
	alias := f.newAlias(me, "new --pull")
	if c := f.mail("shop@shop.example", alias, "Subject: hi\n\nx\n"); c != 250 {
		t.Fatal(c)
	}
	select {
	case got := <-stored:
		if got != dir {
			t.Fatalf("stored %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no OnStore")
	}

	// Another device of the account may not register, and gets the key only with pullkey: then the old token is gone
	code := strings.Fields(f.must(me, "link"))
	f.must(other, "link "+code[len(code)-1])
	f.fails(other, "push "+token, "only the device that holds the pull key")
	f.must(other, "pullkey")
	if _, ok := f.boxes.PushFor(dir, time.Now()); ok {
		t.Fatal("push survived a new pull key")
	}
	f.must(other, "push "+token)
	if _, ok := f.boxes.PushFor(dir, time.Now()); !ok {
		t.Fatal("not registered")
	}
	f.must(me, "push off")
	if _, ok := f.boxes.PushFor(dir, time.Now()); ok {
		t.Fatal("push off kept it")
	}
	// Revoking the device with the pull key removes its registration too
	f.must(other, "push "+token)
	keys := f.must(me, "keys")
	n := ""
	for _, l := range strings.Split(keys, "\n") {
		if fl := strings.Fields(l); len(fl) > 0 && !strings.Contains(l, "this device") {
			n = fl[0]
		}
	}
	f.must(me, "revoke "+n)
	if _, ok := f.boxes.PushFor(dir, time.Now()); ok {
		t.Fatal("push survived revoke")
	}
	// Without pull there is nothing to register
	third := testutil.NewDevice()
	if _, err := f.db.Redeem(third.Signer.PublicKey().Marshal(), "g20-push", 20, 1, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.fails(third, "push "+token, "pull is not active")
}
