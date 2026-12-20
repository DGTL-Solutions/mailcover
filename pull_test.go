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
	if c := f.mail("shop@shop.example", alias, "Subject: geheim\n\nder Inhalt\n"); c != 250 {
		t.Fatalf("pull-Mail: %d", c)
	}
	if out := f.must(me, "status"); !strings.Contains(out, "1 waiting") || !strings.Contains(out, "credits:   19") {
		t.Fatal(out)
	}

	// Auf der Platte nur Chiffretext
	filepath.Walk(f.boxes.Dir, func(p string, _ os.FileInfo, _ error) error {
		if b, err := os.ReadFile(p); err == nil && (bytes.Contains(b, []byte("der Inhalt")) || bytes.Contains(b, []byte("shop.example"))) {
			t.Fatalf("Klartext in %s", p)
		}
		return nil
	})

	// Ein zweites Gerät desselben Kontos holt ab, entschlüsseln kann nur der Pull-Schlüssel
	code := regexp.MustCompile(`link ([a-z2-7]{13})`).FindStringSubmatch(f.must(me, "link"))
	phone := newDevice()
	f.must(phone, "link "+code[1])
	raw, _ := f.raw(phone, "pull")
	files := untar(t, raw)
	if len(files) != 1 {
		t.Fatalf("%d Dateien", len(files))
	}
	var id string
	for name, ct := range files {
		id = strings.TrimSuffix(name, ".age")
		if _, err := ageDecrypt(phone.priv, ct); err == nil {
			t.Fatal("falscher Schlüssel entschlüsselt")
		}
		pt, err := ageDecrypt(me.priv, ct)
		if err != nil || !bytes.Contains(pt, []byte("der Inhalt")) || !bytes.Contains(pt, []byte("X-Mailcover-Alias: "+alias)) {
			t.Fatalf("%v %q", err, pt)
		}
	}
	// Fremde können weder abholen noch löschen
	f.fails(newDevice(), "pull", "no account")
	f.fails(newDevice(), "ack "+id, "no account")
	if out := f.must(me, "ack "+id+" ../../etc/passwd zz"); !strings.Contains(out, "deleted 1") {
		t.Fatal(out)
	}
	if raw, _ := f.raw(me, "pull"); len(untar(t, raw)) != 0 {
		t.Fatal("nach ack noch da")
	}

	// Ein Konto mit Weiterleitung, aber ohne Pull, kann keine Pull-Aliasse anlegen und nicht abholen
	other := newDevice()
	f.must(other, "redeem "+SignAdminVoucher(f.adminKey, 2, time.Now().AddDate(0, 0, 1)))
	f.fails(other, "new --pull", "pull is not active")
	f.fails(other, "pull", "pull is not active")
	f.fails(other, "off "+alias, "unknown alias")

	// off löscht den Pull-Alias
	f.must(me, "off "+alias)
	if c := f.mail("shop@shop.example", alias, "Subject: x\n\ny\n"); c != 550 {
		t.Fatalf("nach off: %d", c)
	}

	// Wird das Gerät mit dem Pull-Schlüssel gesperrt, kommt es nicht mehr an die Post und neue Post
	// wartet beim Absender, bis ein anderes Gerät pullkey ausführt.
	alias2 := f.newAlias(phone, "new --pull")
	if out := f.must(phone, "revoke 1"); !strings.Contains(out, "pull key") {
		t.Fatal(out)
	}
	if c := f.mail("shop@shop.example", alias2, "Subject: x\n\ny\n"); c != 450 {
		t.Fatalf("ohne Pull-Schlüssel: %d", c)
	}
	f.fails(me, "pull", "no account")
	f.must(phone, "pullkey")
	if c := f.mail("shop@shop.example", alias2, "Subject: neu\n\nfürs Telefon\n"); c != 250 {
		t.Fatalf("nach pullkey: %d", c)
	}
	raw, _ = f.raw(phone, "pull")
	for _, ct := range untar(t, raw) {
		if pt, err := ageDecrypt(phone.priv, ct); err != nil || !bytes.Contains(pt, []byte("fürs Telefon")) {
			t.Fatalf("%v %q", err, pt)
		}
	}
}

func TestPullExpiryAndSweep(t *testing.T) {
	db, _ := newTestDB(t)
	b := &Boxes{Dir: t.TempDir(), DB: db, Quota: 3*4096 - 1} // "hallo" belegt 8 KiB, 4 KiB Inhalt 12 KiB
	k, box := pullKey(), "box1"
	now := time.Now()
	if err := b.Store(box, []byte("x"), now); err != errBoxExpired {
		t.Fatalf("ohne until: %v", err)
	}
	day := uint32(now.Unix() / 86400)
	b.Sync(box, [32]byte{}, day)
	if err := b.State(box, now); err != errBoxNoKey {
		t.Fatalf("ohne Schlüssel: %v", err)
	}
	if err := b.Store(box, []byte("x"), now); err != errBoxNoKey {
		t.Fatalf("ohne Schlüssel: %v", err)
	}
	b.Sync(box, k, day)
	if err := b.Store(box, []byte("hallo"), now); err != nil {
		t.Fatal(err)
	}
	if _, n := b.Usage(box); n != 1 {
		t.Fatal(n)
	}
	// Nach Ablauf der 72 h wird nichts mehr geliefert, auch vor dem Aufräumen
	n := 0
	b.Pull(box, now.Add(PullTTL+time.Minute), func(pullEntry, []byte) error { n++; return nil })
	if n != 0 {
		t.Fatal("alte Mail geliefert")
	}
	b.Sweep(now.Add(PullTTL + time.Minute))
	if _, n := b.Usage(box); n != 0 {
		t.Fatal("nach 72 h nicht gelöscht")
	}
	b.Sweep(now.AddDate(0, 0, pullGrace+2))
	if _, err := os.Stat(filepath.Join(b.Dir, db.boxDir(box))); !os.IsNotExist(err) {
		t.Fatal("abgelaufenes Postfach bleibt")
	}
	if err := b.Store(box, make([]byte, 4096), now); err != errBoxExpired {
		t.Fatal(err)
	}
	b.Sync(box, k, day+1)
	if err := b.Store(box, make([]byte, 4096), now); err != errBoxFull {
		t.Fatalf("Quote: %v", err)
	}
	old := diskFree
	t.Cleanup(func() { diskFree = old })
	diskFree = func(string) (uint64, error) { return pullReserve / 4, nil }
	if err := b.Store(box, []byte("x"), now); err != errDiskFull {
		t.Fatalf("volle Platte: %v", err)
	}
}

// Je Postfach ein Abruf gleichzeitig.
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
		t.Fatalf("zweiter Abruf: %v", err)
	}
	if err := b.Pull("b", now, func(pullEntry, []byte) error { return nil }); err != nil {
		t.Fatalf("danach: %v", err)
	}
	// Ein Sweep während des Abrufs sperrt das Postfach danach nicht für immer
	b.Pull("b", now, func(pullEntry, []byte) error { b.Sweep(now); return nil })
	if err := b.Pull("b", now, func(pullEntry, []byte) error { return nil }); err != nil {
		t.Fatalf("nach Sweep im Abruf: %v", err)
	}
	if used, total := b.state(db.boxDir("b")).used, b.total; used != total || used == 0 {
		t.Fatalf("Zählung nach Sweep: %d %d", used, total)
	}
}

// syncRound mit einer tar-Datei statt ssh: entschlüsselt in den Maildir, Fremdes bleibt liegen.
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

// Wer viele Postfächer flutet, nimmt den anderen nie ihren Boden.
func TestPullFloorAndPool(t *testing.T) {
	const u = 8192
	db, _ := newTestDB(t)
	now := time.Now()
	today := uint32(now.Unix() / 86400)
	ovh, _ := ageEncrypt(sshWire(pullKey()), nil)
	msg := func() []byte { return make([]byte, 1000-len(ovh)) } // Chiffretext 1000 Byte, belegt u = 8 KiB
	b := &Boxes{Dir: t.TempDir(), DB: db, Floor: u, Quota: 5 * u, Cap: 6 * u}
	A, B, C := "A", "B", "C"
	for _, k := range []string{A, B} {
		b.Sync(k, pullKey(), today)
	}
	if !b.CanSell(now) {
		t.Fatal("dritter Platz sollte frei sein") // 3 Böden = 3000 = Cap/2
	}
	b.Sync(C, pullKey(), today)
	if b.CanSell(now) {
		t.Fatal("vierter Platz verkauft")
	}
	// A nimmt den ganzen Rest, B und C behalten je 1000
	for i := range 4 {
		if err := b.Store(A, msg(), now); err != nil {
			t.Fatalf("A %d: %v", i, err)
		}
	}
	if err := b.Store(A, msg(), now); err != errDiskFull {
		t.Fatalf("A über den Rest: %v", err)
	}
	if err := b.Store(B, msg(), now); err != nil {
		t.Fatalf("B im Boden: %v", err)
	}
	if err := b.Store(B, msg(), now); err != errDiskFull {
		t.Fatalf("B über Boden bei vollem Rest: %v", err)
	}
	if err := b.Store(C, msg(), now); err != nil {
		t.Fatalf("C im Boden: %v", err)
	}
	// Nach Neustart derselbe Stand
	b2 := &Boxes{Dir: b.Dir, DB: db, Floor: u, Quota: 5 * u, Cap: 6 * u}
	if err := b2.Store(A, msg(), now); err != errDiskFull {
		t.Fatalf("nach Neustart: %v", err)
	}
	// A holt ab, damit ist wieder Platz für B
	var ids []string
	b2.Pull(A, now, func(e pullEntry, _ []byte) error { ids = append(ids, e.ID); return nil })
	if n := b2.Ack(A, ids); n != 4 {
		t.Fatal(n)
	}
	if err := b2.Store(B, msg(), now); err != nil {
		t.Fatalf("B nach ack: %v", err)
	}
	// Abgelaufene Postfächer reservieren nichts mehr
	b2.Sync(C, pullKey(), today-1)
	if !b2.CanSell(now) {
		t.Fatal("Platz von C nicht frei")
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
		t.Fatalf("über der Grenze: %d", c)
	}
	if c, _ := s.store("198.51.100.1", target, make([]byte, 3000)); c != 250 {
		t.Fatalf("anderer Absender: %d", c)
	}
}
