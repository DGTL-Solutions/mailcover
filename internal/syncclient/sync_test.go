package syncclient

import (
	"archive/tar"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/agecrypt"
	"github.com/DGTL-Solutions/mailcover/internal/testutil"
)

// syncRound with a tar file instead of ssh: decrypts into the Maildir, foreign files are left alone.
func TestSyncRound(t *testing.T) {
	me := testutil.NewDevice()
	wire := me.Signer.PublicKey().Marshal()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	add := func(name string, data []byte) {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: time.Unix(1700000000, 0)})
		tw.Write(data)
	}
	good, _ := agecrypt.Encrypt(wire, []byte("Subject: a\r\n\r\nb\r\n"))
	foreign, _ := agecrypt.Encrypt(testutil.NewDevice().Signer.PublicKey().Marshal(), []byte("x"))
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
	ids, bad, err := syncRound(exec.Command("cat", tf), me.Priv, md)
	if err != nil || bad != 2 || len(ids) != 1 || ids[0] != strings.Repeat("a", 32) {
		t.Fatalf("%v %d %v", ids, bad, err)
	}
	got, _ := os.ReadFile(filepath.Join(md, "new", "1700000000."+ids[0]+".mailcover"))
	if string(got) != "Subject: a\r\n\r\nb\r\n" {
		t.Fatalf("%q", got)
	}
}
