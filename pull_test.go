package main

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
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
	me := newDevice()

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
	phone := newDevice()
	f.must(phone, "link "+code[1])
	raw, _ := f.raw(phone, "pull")
	files := untar(t, raw)
	if len(files) != 1 {
		t.Fatalf("%d files", len(files))
	}
	var id string
	for name, ct := range files {
		id = strings.TrimSuffix(name, ".age")
		if _, err := ageDecrypt(phone.priv, ct); err == nil {
			t.Fatal("wrong key decrypted")
		}
		pt, err := ageDecrypt(me.priv, ct)
		if err != nil || !bytes.Contains(pt, []byte("the content")) || !bytes.Contains(pt, []byte("X-Mailcover-Alias: "+alias)) {
			t.Fatalf("%v %q", err, pt)
		}
	}
	// Strangers can neither fetch nor delete
	f.fails(newDevice(), "pull", "no account")
	f.fails(newDevice(), "ack "+id, "no account")
	if out := f.must(me, "ack "+id+" ../../etc/passwd zz"); !strings.Contains(out, "deleted 1") {
		t.Fatal(out)
	}
	if raw, _ := f.raw(me, "pull"); len(untar(t, raw)) != 0 {
		t.Fatal("still there after ack")
	}

	// An account with forwarding but without pull cannot create pull aliases and cannot fetch
	other := newDevice()
	f.must(other, "redeem "+SignAdminVoucher(f.adminKey, 2, time.Now().AddDate(0, 0, 1)))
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
		if pt, err := ageDecrypt(phone.priv, ct); err != nil || !bytes.Contains(pt, []byte("for the phone")) {
			t.Fatalf("%v %q", err, pt)
		}
	}
}

func TestPullExpiryAndSweep(t *testing.T) {
	db, _ := newTestDB(t)
	b := &Boxes{Dir: t.TempDir(), DB: db, Quota: 3*4096 - 1} // "hello" uses 8 KiB, 4 KiB content 12 KiB
	k, box := pullKey(), "box1"
	now := time.Now()
	if err := b.Store(box, []byte("x"), now); err != errBoxExpired {
		t.Fatalf("without until: %v", err)
	}
	day := uint32(now.Unix() / 86400)
	b.Sync(box, [32]byte{}, day)
	if err := b.State(box, now); err != errBoxNoKey {
		t.Fatalf("without key: %v", err)
	}
	if err := b.Store(box, []byte("x"), now); err != errBoxNoKey {
		t.Fatalf("without key: %v", err)
	}
	b.Sync(box, k, day)
	if err := b.Store(box, []byte("hello"), now); err != nil {
		t.Fatal(err)
	}
	if _, n := b.Usage(box); n != 1 {
		t.Fatal(n)
	}
	// After the 72 h expire nothing is delivered any more, even before the cleanup
	n := 0
	b.Pull(box, now.Add(PullTTL+time.Minute), func(pullEntry, []byte) error { n++; return nil })
	if n != 0 {
		t.Fatal("old mail delivered")
	}
	b.Sweep(now.Add(PullTTL + time.Minute))
	if _, n := b.Usage(box); n != 0 {
		t.Fatal("not deleted after 72 h")
	}
	b.Sweep(now.AddDate(0, 0, pullGrace+2))
	if _, err := os.Stat(filepath.Join(b.Dir, db.boxDir(box))); !os.IsNotExist(err) {
		t.Fatal("expired mailbox remains")
	}
	if err := b.Store(box, make([]byte, 4096), now); err != errBoxExpired {
		t.Fatal(err)
	}
	b.Sync(box, k, day+1)
	if err := b.Store(box, make([]byte, 4096), now); err != errBoxFull {
		t.Fatalf("quota: %v", err)
	}
	old := diskFree
	t.Cleanup(func() { diskFree = old })
	diskFree = func(string) (uint64, error) { return pullReserve / 4, nil }
	if err := b.Store(box, []byte("x"), now); err != errDiskFull {
		t.Fatalf("full disk: %v", err)
	}
}

// One fetch at a time per mailbox.
func TestPullBusy(t *testing.T) {
	db, _ := newTestDB(t)
	b := &Boxes{Dir: t.TempDir(), DB: db}
	now := time.Now()
	b.Sync("b", pullKey(), uint32(now.Unix()/86400))
	b.Store("b", []byte("x"), now)
	err := b.Pull("b", now, func(pullEntry, []byte) error {
		return b.Pull("b", now, func(pullEntry, []byte) error { return nil })
	})
	if err != errPullBusy {
		t.Fatalf("second fetch: %v", err)
	}
	if err := b.Pull("b", now, func(pullEntry, []byte) error { return nil }); err != nil {
		t.Fatalf("afterwards: %v", err)
	}
	// A sweep during the fetch does not lock the mailbox forever afterwards
	b.Pull("b", now, func(pullEntry, []byte) error { b.Sweep(now); return nil })
	if err := b.Pull("b", now, func(pullEntry, []byte) error { return nil }); err != nil {
		t.Fatalf("after sweep during fetch: %v", err)
	}
	if used, total := b.state(db.boxDir("b")).used, b.total; used != total || used == 0 {
		t.Fatalf("count after sweep: %d %d", used, total)
	}
}

// syncRound with a tar file instead of ssh: decrypts into the Maildir, foreign files are left alone.
func TestSyncRound(t *testing.T) {
	me := newDevice()
	wire := me.signer.PublicKey().Marshal()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	add := func(name string, data []byte) {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: time.Unix(1700000000, 0)})
		tw.Write(data)
	}
	good, _ := ageEncrypt(wire, []byte("Subject: a\r\n\r\nb\r\n"))
	foreign, _ := ageEncrypt(newDevice().signer.PublicKey().Marshal(), []byte("x"))
	add(strings.Repeat("a", 32)+".age", good)
	add(strings.Repeat("b", 32)+".age", foreign)
	add("../"+strings.Repeat("c", 29)+".age", good)
	tw.Close()
	dir := t.TempDir()
	tf := filepath.Join(dir, "in.tar")
	os.WriteFile(tf, buf.Bytes(), 0o600)
	md := filepath.Join(dir, "Mail")
	for _, s := range []string{"tmp", "new", "cur"} {
		os.MkdirAll(filepath.Join(md, s), 0o700)
	}
	ids, bad, err := syncRound(exec.Command("cat", tf), me.priv, md)
	if err != nil || bad != 2 || len(ids) != 1 || ids[0] != strings.Repeat("a", 32) {
		t.Fatalf("%v %d %v", ids, bad, err)
	}
	got, _ := os.ReadFile(filepath.Join(md, "new", "1700000000."+ids[0]+".mailcover"))
	if string(got) != "Subject: a\r\n\r\nb\r\n" {
		t.Fatalf("%q", got)
	}
}

func pullKey() [32]byte {
	var k [32]byte
	copy(k[:], newDevice().priv.Public().(ed25519.PublicKey))
	return k
}

// Whoever floods many mailboxes never takes the others' floor.
func TestPullFloorAndPool(t *testing.T) {
	const u = 8192
	db, _ := newTestDB(t)
	now := time.Now()
	today := uint32(now.Unix() / 86400)
	ovh, _ := ageEncrypt(sshWire(pullKey()), nil)
	msg := func() []byte { return make([]byte, 1000-len(ovh)) } // ciphertext 1000 bytes, uses u = 8 KiB
	b := &Boxes{Dir: t.TempDir(), DB: db, Floor: u, Quota: 5 * u, Cap: 6 * u}
	A, B, C := "A", "B", "C"
	for _, k := range []string{A, B} {
		b.Sync(k, pullKey(), today)
	}
	if !b.CanSell(now) {
		t.Fatal("third slot should be free") // 3 floors = 3000 = Cap/2
	}
	b.Sync(C, pullKey(), today)
	if b.CanSell(now) {
		t.Fatal("fourth slot sold")
	}
	// A takes the whole remainder, B and C keep 1000 each
	for i := range 4 {
		if err := b.Store(A, msg(), now); err != nil {
			t.Fatalf("A %d: %v", i, err)
		}
	}
	if err := b.Store(A, msg(), now); err != errDiskFull {
		t.Fatalf("A beyond the remainder: %v", err)
	}
	if err := b.Store(B, msg(), now); err != nil {
		t.Fatalf("B within floor: %v", err)
	}
	if err := b.Store(B, msg(), now); err != errDiskFull {
		t.Fatalf("B above floor with full remainder: %v", err)
	}
	if err := b.Store(C, msg(), now); err != nil {
		t.Fatalf("C within floor: %v", err)
	}
	// Same state after restart
	b2 := &Boxes{Dir: b.Dir, DB: db, Floor: u, Quota: 5 * u, Cap: 6 * u}
	if err := b2.Store(A, msg(), now); err != errDiskFull {
		t.Fatalf("after restart: %v", err)
	}
	// A fetches, so there is room for B again
	var ids []string
	b2.Pull(A, now, func(e pullEntry, _ []byte) error { ids = append(ids, e.ID); return nil })
	if n := b2.Ack(A, ids); n != 4 {
		t.Fatal(n)
	}
	if err := b2.Store(B, msg(), now); err != nil {
		t.Fatalf("B after ack: %v", err)
	}
	// Expired mailboxes no longer reserve anything
	b2.Sync(C, pullKey(), today-1)
	if !b2.CanSell(now) {
		t.Fatal("C's space not freed")
	}
}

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

// pullAccount creates an account with pull and puts a mail of size bytes into its mailbox.
func pullAccount(f *flow, height uint64, size int) device {
	f.t.Helper()
	dev := newDevice()
	v := regexp.MustCompile(`p-[a-z2-7]{26}`).FindString(f.must(dev, "buy pull"))
	f.pay(v, 90_000_000_000, height)
	f.must(dev, "redeem "+v)
	s, err := f.db.Whoami(dev.signer.PublicKey().Marshal())
	if err != nil || !s.Has {
		f.t.Fatal(err)
	}
	if err := f.boxes.Store(pullBox(s.Acct), make([]byte, size), time.Now()); err != nil {
		f.t.Fatal(err)
	}
	return dev
}

// startPull starts pull and returns stdout without reading it. done is closed when the session ends.
func startPull(f *flow, dev device) (io.Reader, <-chan error) {
	f.t.Helper()
	c, err := ssh.Dial("tcp", f.sshAddr, &ssh.ClientConfig{
		User: "any", Auth: []ssh.AuthMethod{ssh.PublicKeys(dev.signer)},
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

func (b *Boxes) running() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pulls
}

func waitRunning(t *testing.T, b *Boxes, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); b.running() != n; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d fetches instead of %d", b.running(), n)
		}
	}
}

func shortPull(t *testing.T, idle, max time.Duration) {
	oi, om := pullIdle.Load(), pullMax.Load()
	pullIdle.Store(int64(idle))
	pullMax.Store(int64(max))
	t.Cleanup(func() { pullIdle.Store(oi); pullMax.Store(om) })
}

// A client that does not read holds none of the shared fetch slots: after pullIdle without progress
// the connection is closed and other mailboxes get their turn.
func TestPullStalledClientFreesSlot(t *testing.T) {
	shortPull(t, time.Second, time.Minute)
	f := newFlow(t)
	other := pullAccount(f, 990, 1000)
	// More than the SSH window (2 MiB): the server gets stuck writing
	var devs []device
	for i := range pullPulls {
		devs = append(devs, pullAccount(f, uint64(980+i), 3<<20))
	}
	var stalled []<-chan error
	for _, dev := range devs {
		_, done := startPull(f, dev)
		stalled = append(stalled, done)
	}
	waitRunning(t, f.boxes, pullPulls)
	f.fails(other, "pull", errPullBusy.Error())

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

// A client that reads slowly but steadily is not cut off, even if one mail takes longer than pullIdle.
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

// Even a client that reads steadily gets at most pullMax.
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
