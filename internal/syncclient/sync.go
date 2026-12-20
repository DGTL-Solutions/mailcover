// Package syncclient is the client of mailcover sync: it fetches, decrypts and acknowledges pull mail.
package syncclient

// mailcover sync: the client for pull. Fetches the encrypted mails via the system's ssh (with its
// configuration and known_hosts), decrypts them here with the private key, puts them into a Maildir
// and only then deletes them on the server. The key never leaves the machine.

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/DGTL-Solutions/mailcover/internal/agecrypt"
	"github.com/DGTL-Solutions/mailcover/internal/store"
)

func Run(args []string) error {
	home, _ := os.UserHomeDir()
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	keyFile := fs.String("i", filepath.Join(home, ".ssh", "mailcover"), "private ed25519 key")
	host := fs.String("host", "ssh.mailcover.de", "SSH-Host")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: mailcover sync [-i key] [-host host] <maildir>")
	}
	md := fs.Arg(0)
	priv, err := loadEdKey(*keyFile)
	if err != nil {
		return err
	}
	for _, sub := range []string{"tmp", "new", "cur"} {
		if err := os.MkdirAll(filepath.Join(md, sub), 0o700); err != nil {
			return err
		}
	}
	// Freshly created directories must themselves be safely on disk before anything is acknowledged
	if err := syncDir(md); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(filepath.Clean(md))); err != nil {
		return err
	}
	sshCmd := func(cmd ...string) *exec.Cmd {
		return exec.Command("ssh", append([]string{"-i", *keyFile, "-o", "IdentitiesOnly=yes", *host}, cmd...)...)
	}
	total, failed := 0, 0
	// The server delivers everything there is per round. Another round fetches what arrived in the
	// meantime. Stop as soon as a round brings nothing new, after 10 rounds at the latest.
	for round := 0; round < 10; round++ {
		got, bad, err := syncRound(sshCmd("pull"), priv, md)
		total += len(got)
		failed = bad
		progress := len(got) > 0
		for len(got) > 0 {
			n := min(len(got), 100)
			if out, err := sshCmd(append([]string{"ack"}, got[:n]...)...).CombinedOutput(); err != nil {
				return fmt.Errorf("ack: %v: %s", err, bytes.TrimSpace(out))
			}
			got = got[n:]
		}
		if err != nil {
			return err
		}
		if !progress {
			break
		}
	}
	fmt.Printf("%d new in %s\n", total, md)
	if failed > 0 {
		return fmt.Errorf("%d could not be decrypted with %s and stay on the server", failed, *keyFile)
	}
	return nil
}

// syncRound fetches one round. It returns the IDs that are safely in the Maildir.
// Deletion on the server happens only after fsync of file and directory.
func syncRound(cmd *exec.Cmd, priv ed25519.PrivateKey, md string) (ids []string, bad int, err error) {
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, 0, err
	}
	if err := cmd.Start(); err != nil {
		return nil, 0, err
	}
	tr := tar.NewReader(out)
	for {
		h, rerr := tr.Next()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			err = rerr
			break
		}
		id := strings.TrimSuffix(h.Name, ".age")
		if len(id) != 32 || strings.ContainsAny(id, "/\\.") || h.Size > 64<<20 {
			bad++
			continue
		}
		ct, rerr := io.ReadAll(io.LimitReader(tr, h.Size))
		if rerr != nil {
			err = rerr
			break
		}
		pt, derr := agecrypt.Decrypt(priv, ct)
		if derr != nil {
			bad++
			continue
		}
		name := fmt.Sprintf("%d.%s.mailcover", h.ModTime.Unix(), id)
		tmp, werr := writeSynced(filepath.Join(md, "tmp"), pt)
		if werr != nil {
			err = werr
			break
		}
		if rerr := os.Rename(tmp, filepath.Join(md, "new", name)); rerr != nil {
			err = rerr
			break
		}
		ids = append(ids, id)
	}
	io.Copy(io.Discard, out)
	if werr := cmd.Wait(); werr != nil && err == nil {
		err = fmt.Errorf("pull: %v: %s", werr, bytes.TrimSpace(stderr.Bytes()))
	}
	if len(ids) > 0 {
		if serr := syncDir(filepath.Join(md, "new")); serr != nil {
			return nil, bad, serr // acknowledge nothing, it comes again next time
		}
	}
	return ids, bad, err
}

// writeSynced writes to a new file with a unique name (two concurrent syncs do not interfere).
func writeSynced(dir string, b []byte) (string, error) {
	f, err := os.CreateTemp(dir, "mailcover-*")
	if err != nil {
		return "", err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return f.Name(), err
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func loadEdKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ssh.ParseRawPrivateKey(b)
	var pm *ssh.PassphraseMissingError
	if errors.As(err, &pm) {
		var pass []byte
		if pass, err = readPassphrase("passphrase for " + path + ": "); err != nil {
			return nil, err
		}
		k, err = ssh.ParseRawPrivateKeyWithPassphrase(b, pass)
		clear(pass)
	}
	if err != nil {
		return nil, err
	}
	if p, ok := k.(*ed25519.PrivateKey); ok {
		return *p, nil
	}
	return nil, store.ErrNeedEd25519
}

// readPassphrase reads from the terminal without echo (stty, to stay with the Go stdlib).
func readPassphrase(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("key has a passphrase and there is no terminal")
	}
	defer tty.Close()
	stty := func(arg string) {
		c := exec.Command("stty", arg)
		c.Stdin = tty
		c.Run()
	}
	fmt.Fprint(tty, prompt)
	stty("-echo")
	defer func() { stty("echo"); fmt.Fprintln(tty) }()
	var line []byte
	b := make([]byte, 1)
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		n, err := tty.Read(b)
		if err != nil || n == 0 || b[0] == '\n' || b[0] == '\r' {
			break
		}
		line = append(line, b[0])
	}
	return line, nil
}
