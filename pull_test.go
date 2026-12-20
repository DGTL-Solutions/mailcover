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
	alias := strings.TrimSpace(f.must(me, "new --pull"))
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
}

func TestPullExpiryAndSweep(t *testing.T) {
	db, _ := newTestDB(t)
	b := &Boxes{Dir: t.TempDir(), DB: db, Quota: 4096}
	var k [32]byte
	copy(k[:], newDevice().priv.Public().(ed25519.PublicKey))
	now := time.Now()
	if err := b.Store(k, []byte("x"), now); err != errBoxExpired {
		t.Fatalf("ohne until: %v", err)
	}
	day := uint32(now.Unix() / 86400)
	b.Renew(k, day)
	if err := b.Store(k, []byte("hallo"), now); err != nil {
		t.Fatal(err)
	}
	if _, n := b.Usage(k); n != 1 {
		t.Fatal(n)
	}
	b.Sweep(now.Add(PullTTL + time.Minute))
	if _, n := b.Usage(k); n != 0 {
		t.Fatal("nach 72 h nicht gelöscht")
	}
	b.Sweep(now.AddDate(0, 0, pullGrace+2))
	if _, err := os.Stat(b.dir(k)); !os.IsNotExist(err) {
		t.Fatal("abgelaufenes Postfach bleibt")
	}
	if err := b.Store(k, make([]byte, 4096), now); err != errBoxExpired {
		t.Fatal(err)
	}
	b.Renew(k, day+1)
	if err := b.Store(k, make([]byte, 4096), now); err != errBoxFull {
		t.Fatalf("Quote: %v", err)
	}
	old := diskFree
	t.Cleanup(func() { diskFree = old })
	diskFree = func(string) (uint64, error) { return pullReserve, nil }
	if err := b.Store(k, []byte("x"), now); err != errDiskFull {
		t.Fatalf("volle Platte: %v", err)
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
	ids, bad, more, err := syncRound(exec.Command("cat", tf), me.priv, md)
	if err != nil || bad != 2 || more || len(ids) != 1 || ids[0] != strings.Repeat("a", 32) {
		t.Fatalf("%v %d %v %v", ids, bad, more, err)
	}
	got, _ := os.ReadFile(filepath.Join(md, "new", "1700000000."+ids[0]+".mailcover"))
	if string(got) != "Subject: a\r\n\r\nb\r\n" {
		t.Fatalf("%q", got)
	}
}
