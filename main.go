// mailcover: Zero-Knowledge-Mailaliasse. Ein Programm, keine Datenbank, keine Logs, keine Queue.
//
// Befehle siehe usage().
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

type config struct {
	Domain   string
	Hostname string
	Data     string
	Listen   string
	CertFile string
	KeyFile  string
}

func loadConfig() (config, error) {
	c := config{
		Domain:   strings.ToLower(os.Getenv("MAILCOVER_DOMAIN")),
		Hostname: strings.ToLower(os.Getenv("MAILCOVER_HOSTNAME")),
		Data:     os.Getenv("MAILCOVER_DATA"),
		Listen:   os.Getenv("MAILCOVER_LISTEN"),
	}
	if c.Domain == "" {
		return c, errors.New("MAILCOVER_DOMAIN fehlt (z. B. mailcover.de)")
	}
	if c.Hostname == "" {
		c.Hostname = "mx." + c.Domain
	}
	if c.Data == "" {
		c.Data = "/data"
	}
	if c.Listen == "" {
		c.Listen = ":2525"
	}
	c.CertFile = filepath.Join(c.Data, "tls.crt")
	c.KeyFile = filepath.Join(c.Data, "tls.key")
	return c, nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	cfg, err := loadConfig()
	if err != nil {
		fail(err)
	}
	switch cmd {
	case "serve":
		err = serve(cfg)
	case "init":
		err = cmdInit(cfg)
	case "dns":
		err = cmdDNS(cfg, args)
	case "new":
		err = cmdNew(cfg, args)
	case "off":
		err = cmdOff(cfg, args)
	case "to":
		err = cmdTo(cfg, args)
	case "check":
		err = cmdCheck(cfg, args)
	case "owner":
		err = cmdOwner(cfg, args)
	default:
		usage()
	}
	if err != nil {
		fail(err)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `mailcover

  serve                           SMTP-Dienst starten
  init                            Tabelle, TLS-Schlüssel und Owner-Key anlegen (einmalig)
  dns [ipv4] [ipv6]               DNS-Einträge ausgeben
  new --to ziel@x.de [alias]      neuer Alias; mit alias: vorhandenen wieder eintragen  (Owner-Key)
  off <alias>                     Alias löschen, Platz wird wieder frei                 (Owner-Key)
  to <alias> --to neu@x.de        Ziel ändern                                           (Owner-Key)
  check <alias>                   Ziel anzeigen
  owner add                       weiteren Owner-Key würfeln, einmal anzeigen           (Owner-Key)
  owner off <platz>               Owner entfernen, seine Aliasse leiten weiter          (Owner-Key)

Umgebung: MAILCOVER_DOMAIN, MAILCOVER_HOSTNAME, MAILCOVER_DATA, MAILCOVER_LISTEN,
          MAILCOVER_OWNER_KEY (Wert "-" liest ihn von stdin)
`)
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "Fehler:", err)
	os.Exit(1)
}

// ---------- serve ----------

func serve(cfg config) error {
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("TLS-Schlüssel fehlt, erst `mailcover init` ausführen: %w", err)
	}
	srv := &Server{
		Hostname: cfg.Hostname,
		Domain:   cfg.Domain,
		// Go bietet in TLS 1.3 standardmäßig den hybriden Post-Quanten-Schlüsseltausch X25519MLKEM768 an
		TLS:   &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		Relay: NewRelay(cfg.Hostname, cfg.Domain),
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go srv.WatchTable(ctx, cfg.Data)

	l, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	return srv.Serve(l)
}

// ---------- Verwaltung ----------

// ownerKey liest MAILCOVER_OWNER_KEY. Mit dem Wert "-" kommt der Schlüssel über stdin,
// dann taucht er weder in Prozesslisten noch in sudo-Protokollen auf.
func ownerKey() ([]byte, error) {
	v := os.Getenv("MAILCOVER_OWNER_KEY")
	if v == "-" {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return nil, errors.New("Owner-Key auf stdin erwartet")
		}
		v = line
	}
	return parseOwnerKey(v)
}

func cmdInit(cfg config) error {
	if err := os.MkdirAll(cfg.Data, 0o700); err != nil {
		return err
	}
	path := filepath.Join(cfg.Data, dataFile)
	if _, err := os.Stat(path); err == nil {
		fmt.Println("Tabelle existiert schon, nichts überschrieben.")
	} else {
		// Mit MAILCOVER_OWNER_KEY gibt der Besitzer den Key vor (z. B. aus seinem SSH-Schlüssel abgeleitet,
		// siehe deploy/mc). Sonst wird einer gewürfelt und einmal angezeigt.
		given := os.Getenv("MAILCOVER_OWNER_KEY") != ""
		var key []byte
		if given {
			if key, err = ownerKey(); err != nil {
				return err
			}
		} else {
			key = make([]byte, 32)
			rand.Read(key)
		}
		data, err := newTableData(key)
		if err != nil {
			return err
		}
		if err := writeAtomic(cfg.Data, data); err != nil {
			return err
		}
		fmt.Printf("Tabelle angelegt: %d Plätze, %d Byte, alles Zufall.\n", slotCount, fileLen)
		if !given {
			fmt.Printf(`
OWNER-KEY (nur jetzt sichtbar, nicht auf dem Server gespeichert):

  MAILCOVER_OWNER_KEY=%s

Sicher ablegen, z. B. in Bitwarden. Gebraucht für "new" und "off".
Zum Weiterleiten braucht der Server ihn nicht.

`, base64.StdEncoding.EncodeToString(key))
		}
		clear(key)
	}
	if _, err := os.Stat(cfg.CertFile); err == nil {
		fmt.Println("TLS-Schlüssel existiert schon.")
	} else if err := writeSelfSigned(cfg.CertFile, cfg.KeyFile, cfg.Hostname); err != nil {
		return err
	} else {
		fmt.Println("TLS-Schlüssel erzeugt (selbst signiert, gepinnt per DANE/TLSA).")
	}
	fmt.Println("\nWeiter mit: mailcover dns")
	return nil
}

// notOwn verhindert Ziele in der eigenen Domain, sonst liefe eine Mail im Kreis.
func (cfg config) notOwn(to string) error {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(to)), ".")
	if strings.HasSuffix(d, "@"+strings.ToLower(cfg.Domain)) {
		return errors.New("eigene Aliasse sind als Ziel nicht erlaubt")
	}
	return nil
}

func cmdNew(cfg config, args []string) error {
	fs := flag.NewFlagSet("new", flag.ExitOnError)
	to := fs.String("to", "", "Zieladresse")
	fs.Parse(args)
	if *to == "" || fs.NArg() > 1 {
		return errors.New("new --to ziel@example.org [alias]")
	}
	if err := cfg.notOwn(*to); err != nil {
		return err
	}
	var restore string
	if fs.NArg() == 1 {
		a, ok := normalizeAlias(fs.Arg(0))
		if !ok {
			return errors.New("ungültiger Alias")
		}
		restore = a
	}
	key, err := ownerKey()
	if err != nil {
		return err
	}
	var alias string
	err = update(cfg.Data, func(t *Table) error {
		alias, err = t.NewAlias(key, *to, restore)
		return err
	})
	if err != nil {
		return err
	}
	fmt.Printf("%s@%s\n", alias, cfg.Domain)
	return nil
}

func cmdOff(cfg config, args []string) error {
	if len(args) != 1 {
		return errors.New("off <alias>")
	}
	a, ok := normalizeAlias(args[0])
	if !ok {
		return ErrUnknown
	}
	key, err := ownerKey()
	if err != nil {
		return err
	}
	if err := update(cfg.Data, func(t *Table) error { return t.Off(key, a) }); err != nil {
		return err
	}
	fmt.Println("Gelöscht.")
	return nil
}

func cmdTo(cfg config, args []string) error {
	if len(args) < 1 {
		return errors.New("to <alias> --to neu@example.org")
	}
	fs := flag.NewFlagSet("to", flag.ExitOnError)
	to := fs.String("to", "", "neue Zieladresse")
	fs.Parse(args[1:])
	a, ok := normalizeAlias(args[0])
	if !ok {
		return ErrUnknown
	}
	if *to == "" {
		return errors.New("--to fehlt")
	}
	if err := cfg.notOwn(*to); err != nil {
		return err
	}
	key, err := ownerKey()
	if err != nil {
		return err
	}
	if err := update(cfg.Data, func(t *Table) error { return t.Retarget(key, a, *to) }); err != nil {
		return err
	}
	fmt.Println("Ziel geändert.")
	return nil
}

func cmdCheck(cfg config, args []string) error {
	if len(args) != 1 {
		return errors.New("check <alias>")
	}
	a, ok := normalizeAlias(args[0])
	if !ok {
		return ErrUnknown
	}
	t, err := loadTable(cfg.Data)
	if err != nil {
		return err
	}
	target, found := t.Lookup(a)
	if !found {
		return ErrUnknown
	}
	fmt.Println(target)
	return nil
}

func cmdOwner(cfg config, args []string) error {
	key, err := ownerKey()
	if err != nil {
		return err
	}
	switch {
	case len(args) == 1 && args[0] == "add":
		var nk []byte
		var slot int
		if err := update(cfg.Data, func(t *Table) (err error) { nk, slot, err = t.AddOwner(key); return }); err != nil {
			return err
		}
		fmt.Printf("Owner-Platz %d. Neuer Owner-Key (nur jetzt sichtbar):\n%s\n", slot, base64.StdEncoding.EncodeToString(nk))
		clear(nk)
		return nil
	case len(args) == 2 && args[0] == "off":
		slot, err := strconv.Atoi(args[1])
		if err != nil {
			return errors.New("owner off <platz>")
		}
		if err := update(cfg.Data, func(t *Table) error { return t.RemoveOwner(key, slot) }); err != nil {
			return err
		}
		fmt.Println("Owner entfernt.")
		return nil
	}
	return errors.New("owner add | owner off <platz>")
}
