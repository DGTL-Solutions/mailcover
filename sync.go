package main

// mailcover sync: der Client für Pull. Holt über das ssh des Systems (mit dessen Konfiguration und
// known_hosts) die verschlüsselten Mails, entschlüsselt sie hier mit dem privaten Schlüssel, legt sie
// in einen Maildir und löscht sie erst danach auf dem Server. Der Schlüssel verlässt den Rechner nie.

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
)

func cmdSync(args []string) error {
	home, _ := os.UserHomeDir()
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	keyFile := fs.String("i", filepath.Join(home, ".ssh", "mailcover"), "privater ed25519-Schlüssel")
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
	// Frisch angelegte Ordner müssen selbst sicher auf der Platte stehen, bevor etwas bestätigt wird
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
	// Der Server liefert pro Runde alles, was da ist. Eine weitere Runde holt, was währenddessen
	// ankam. Schluss, sobald eine Runde nichts Neues bringt, spätestens nach 10 Runden.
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

// syncRound holt eine Runde. Zurück kommen die IDs, die sicher im Maildir liegen.
// Gelöscht wird auf dem Server erst nach fsync von Datei und Verzeichnis.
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
		pt, derr := ageDecrypt(priv, ct)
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
			return nil, bad, serr // nichts bestätigen, beim nächsten Mal kommt es noch einmal
		}
	}
	return ids, bad, err
}

// writeSynced schreibt in eine neue Datei mit eindeutigem Namen (zwei sync gleichzeitig stören sich nicht).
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
	return nil, errNeedEd25519
}

// readPassphrase liest vom Terminal ohne Echo (stty, damit es bei Go-Stdlib bleibt).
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
