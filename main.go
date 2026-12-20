// mailcover: Mailaliasse ohne lesbare Daten. Ein Programm, keine Datenbank, keine Logs, keine Queue.
//
// Befehle siehe usage().
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// commit und release setzt deploy/release.sh: -ldflags "-X main.commit=<hash> -X main.release=<tag>"
var commit, release = "dev", "dev"

type config struct {
	Domain    string
	Hostname  string
	SSHHost   string
	Data      string
	Listen    string
	SSHListen string
	TorListen string
	Admin     string
	CertFile  string
	KeyFile   string
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func loadConfig() (config, error) {
	c := config{
		Domain:    strings.ToLower(os.Getenv("MAILCOVER_DOMAIN")),
		Data:      env("MAILCOVER_DATA", "/data"),
		Listen:    env("MAILCOVER_LISTEN", ":2525"),
		SSHListen: os.Getenv("MAILCOVER_SSH_LISTEN"),
		TorListen: os.Getenv("MAILCOVER_TOR_LISTEN"),
		Admin:     os.Getenv("MAILCOVER_ADMIN"),
	}
	if c.Domain == "" {
		return c, errors.New("MAILCOVER_DOMAIN fehlt (z. B. mailcover.de)")
	}
	c.Hostname = strings.ToLower(env("MAILCOVER_HOSTNAME", "mx."+c.Domain))
	c.SSHHost = strings.ToLower(env("MAILCOVER_SSH_HOST", "ssh."+c.Domain))
	c.CertFile = filepath.Join(c.Data, "tls.crt")
	c.KeyFile = filepath.Join(c.Data, "tls.key")
	return c, nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	// Ohne Konfiguration, laufen auf dem Mac
	switch cmd {
	case "voucher-key":
		fail(cmdVoucherKey(args))
		return
	case "voucher":
		fail(cmdVoucher(args))
		return
	case "version":
		fmt.Println(version())
		return
	case "sync":
		fail(cmdSync(args))
		return
	case "nodeproxy":
		fail(cmdNodeProxy(args))
		return
	}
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
	case "migrate":
		err = withOwner(cfg, func(db *DB, key []byte) error {
			n, err := db.MigrateV1(key)
			if err == nil {
				fmt.Printf("%d Aliasse aus v1 übernommen, aliases.bin gelöscht.\n", n)
			}
			return err
		})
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
	case "account":
		err = cmdAccount(cfg, args)
	case "stats":
		err = withOwner(cfg, func(db *DB, _ []byte) error {
			a, c, v, cr := db.Stats()
			fmt.Printf("aliasse %d/%d, konten+schlüssel %d/%d, gutscheine %d/%d, offenes guthaben %d\n", a, nAliases, c, nAccts, v, nVouch, cr)
			return nil
		})
	default:
		usage()
	}
	fail(err)
}

func usage() {
	fmt.Fprint(os.Stderr, `mailcover

  serve                            SMTP- und SSH-Dienst starten
  init                             Datei, dk, TLS- und Host-Schlüssel anlegen (einmalig)        (Owner-Key)
  migrate                          Aliasse aus aliases.bin (v1) übernehmen                       (Owner-Key)
  dns [ipv4] [ipv6]                DNS-Einträge ausgeben
  new --to ziel@x.de [alias]       Alias an beliebiges Ziel, ohne Konto; mit alias: wieder eintragen (Owner-Key)
  off <alias>                      Alias löschen                                                 (Owner-Key)
  to <alias> --to neu@x.de         Ziel ändern                                                   (Owner-Key)
  check <alias>                    Ziel anzeigen
  owner add | owner off <platz>    Owner-Key würfeln bzw. entfernen                              (Owner-Key)
  account <schlüssel> <adresse> <n> Konto mit bestätigter Adresse und n Guthaben anlegen        (Owner-Key)
  stats                            belegte Plätze und offenes Guthaben                           (Owner-Key)
  version                          Commit und SHA-256 dieses Programms

  Auf dem Mac, ohne Datei:
  voucher-key <datei>              Schlüsselpaar für Admin-Gutscheine anlegen
  voucher <datei> <n> <tage>       Admin-Gutschein über n Aliasse, gültig für tage

  Für Nutzer:
  sync [-i key] [-host h] <maildir> Pull-Mails holen, entschlüsseln, in den Maildir legen, löschen

Umgebung: MAILCOVER_DOMAIN, MAILCOVER_HOSTNAME, MAILCOVER_SSH_HOST, MAILCOVER_DATA, MAILCOVER_LISTEN,
          MAILCOVER_SSH_LISTEN, MAILCOVER_TOR_LISTEN, MAILCOVER_ADMIN, MAILCOVER_DNS, MAILCOVER_OWNER_KEY ("-" = stdin),
          MAILCOVER_XMR_ADDRESS, MAILCOVER_XMR_NET, MAILCOVER_PRICE, MAILCOVER_PRICE_PREV,
          MAILCOVER_PRICE_PREV_UNTIL, MAILCOVER_WALLET1, MAILCOVER_WALLET2, MAILCOVER_VOUCHER_PUB,
          MAILCOVER_PULL (Ordner der Pull-Postfächer, leer = Pull aus)
`)
	os.Exit(2)
}

func fail(err error) {
	if err == nil {
		return
	}
	fmt.Fprintln(os.Stderr, "Fehler:", err)
	os.Exit(1)
}

// version liefert Commit und SHA-256 der laufenden Datei.
func version() string {
	sum := "?"
	if p, err := os.Executable(); err == nil {
		if f, err := os.Open(p); err == nil {
			h := sha256.New()
			io.Copy(h, f)
			f.Close()
			sum = hex.EncodeToString(h.Sum(nil))
		}
	}
	return "release " + release + "\ncommit " + commit + "\nsha256 " + sum
}

// ---------- serve ----------

func serve(cfg config) error {
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("TLS-Schlüssel fehlt, erst `mailcover init` ausführen: %w", err)
	}
	db, err := OpenDB(cfg.Data)
	if err != nil {
		return err
	}
	defer db.Close()
	codes := NewCodes()
	var res *net.Resolver
	if a := os.Getenv("MAILCOVER_DNS"); a != "" {
		res = localResolver(a)
	}
	txt := net.DefaultResolver.LookupTXT
	if res != nil {
		txt = retryTXT(res.LookupTXT)
	}
	var boxes *Boxes
	if d := os.Getenv("MAILCOVER_PULL"); d != "" {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		boxes = &Boxes{Dir: d, DB: db}
	}
	srv := &Server{
		Boxes:    boxes,
		Hostname: cfg.Hostname,
		Domain:   cfg.Domain,
		Admin:    cfg.Admin,
		// Go bietet in TLS 1.3 standardmäßig den hybriden Post-Quanten-Schlüsseltausch X25519MLKEM768 an
		TLS:   &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		Relay: NewRelay(cfg.Hostname, cfg.Domain, res),
		DB:    db,
		Codes: codes,
		TXT:   txt,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go srv.WatchDB(ctx)
	if boxes != nil {
		go func() {
			t := time.NewTicker(10 * time.Minute)
			defer t.Stop()
			for {
				boxes.Sweep(time.Now())
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}

	var listeners []net.Listener
	listen := func(addr string) (net.Listener, error) {
		l, err := net.Listen("tcp", addr)
		if err == nil {
			listeners = append(listeners, l)
		}
		return l, err
	}
	l, err := listen(cfg.Listen)
	if err != nil {
		return err
	}
	errc := make(chan error, 3)
	go func() { errc <- srv.Serve(l) }()

	if cfg.SSHListen != "" || cfg.TorListen != "" {
		keys, err := LoadHostKeys(cfg.Data)
		if err != nil {
			return err
		}
		pay, err := loadPay()
		if err != nil {
			return err
		}
		for _, a := range []struct {
			addr string
			tor  bool
		}{{cfg.SSHListen, false}, {cfg.TorListen, true}} {
			if a.addr == "" {
				continue
			}
			sl, err := listen(a.addr)
			if err != nil {
				return err
			}
			d := &SSHD{DB: db, Pay: pay, Codes: codes, Domain: cfg.Domain, Host: cfg.SSHHost, Version: version(), Keys: keys, Tor: a.tor, Boxes: boxes}
			go func() { errc <- d.Serve(sl) }()
		}
	}
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	for _, l := range listeners {
		l.Close()
	}
	return err
}

// loadPay liest die Bezahlung aus der Umgebung. Ohne Adresse und Preise gibt es keinen Verkauf.
// Die Wallet-Zugänge stehen in wallet-login im Datenordner (user:pass), nicht in der Umgebung.
func loadPay() (*Pay, error) {
	var adminPub ed25519.PublicKey
	if v := os.Getenv("MAILCOVER_VOUCHER_PUB"); v != "" {
		k, err := ParseEd25519Pub(v)
		if err != nil {
			return nil, err
		}
		adminPub = k
	}
	addr := os.Getenv("MAILCOVER_XMR_ADDRESS")
	if addr == "" {
		if adminPub == nil {
			return nil, nil
		}
		return &Pay{AdminPub: adminPub}, nil
	}
	p := &Pay{Address: addr, Net: moneroMainnet, AdminPub: adminPub}
	if os.Getenv("MAILCOVER_XMR_NET") == "stagenet" {
		p.Net = moneroStagenet
	}
	var err error
	if p.Prices.Now, err = ParsePrices(os.Getenv("MAILCOVER_PRICE")); err != nil {
		return nil, err
	}
	if v := os.Getenv("MAILCOVER_PRICE_PREV"); v != "" {
		if p.Prices.Prev, err = ParsePrices(v); err != nil {
			return nil, err
		}
		if p.Prices.PrevUntil, err = time.Parse("2006-01-02", os.Getenv("MAILCOVER_PRICE_PREV_UNTIL")); err != nil {
			return nil, errors.New("MAILCOVER_PRICE_PREV_UNTIL: JJJJ-MM-TT")
		}
	}
	if _, err := integratedAddress(addr, p.Net, [8]byte{}); err != nil {
		return nil, fmt.Errorf("MAILCOVER_XMR_ADDRESS: %w", err)
	}
	login, err := os.ReadFile(filepath.Join(env("MAILCOVER_DATA", "/data"), "wallet-login"))
	if err != nil {
		return nil, fmt.Errorf("wallet-login fehlt: %w", err)
	}
	user, pass, _ := strings.Cut(strings.TrimSpace(string(login)), ":")
	for i, k := range []string{"MAILCOVER_WALLET1", "MAILCOVER_WALLET2"} {
		u := os.Getenv(k)
		if u == "" {
			return nil, errors.New(k + " fehlt")
		}
		p.Wallets[i] = &Wallet{URL: u, User: user, Pass: pass}
	}
	return p, nil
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

func withOwner(cfg config, fn func(db *DB, key []byte) error) error {
	key, err := ownerKey()
	if err != nil {
		return err
	}
	defer clear(key)
	db, err := OpenDB(cfg.Data)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.CheckOwner(key); err != nil {
		return err
	}
	return fn(db, key)
}

func cmdInit(cfg config) error {
	if err := os.MkdirAll(cfg.Data, 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(cfg.Data, dbFile)); err == nil {
		fmt.Println("mailcover.bin existiert schon, nichts überschrieben.")
	} else {
		// Mit MAILCOVER_OWNER_KEY gibt der Besitzer den Key vor (aus seinem SSH-Schlüssel abgeleitet,
		// siehe deploy/mc). Sonst wird einer gewürfelt und einmal angezeigt.
		given := os.Getenv("MAILCOVER_OWNER_KEY") != ""
		var key []byte
		var err error
		if given {
			if key, err = ownerKey(); err != nil {
				return err
			}
		} else {
			key = make([]byte, 32)
			rand.Read(key)
		}
		if err := CreateDB(cfg.Data, key); err != nil {
			return err
		}
		fmt.Printf("mailcover.bin angelegt: %d Byte, alles Zufall.\n", db3Len)
		if !given {
			fmt.Printf("\nOWNER-KEY (nur jetzt sichtbar, nicht auf dem Server gespeichert):\n\n  MAILCOVER_OWNER_KEY=%s\n\n",
				base64.StdEncoding.EncodeToString(key))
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
	keys, err := LoadHostKeys(cfg.Data)
	if err != nil {
		return err
	}
	for _, k := range keys {
		fmt.Println("SSH-Host-Schlüssel:", ssh.FingerprintSHA256(k.PublicKey()))
	}
	fmt.Println("\nWeiter mit: mailcover dns")
	return nil
}

// notOwn verhindert Ziele in der eigenen Domain, sonst liefe eine Mail im Kreis.
func (cfg config) notOwn(to string) error {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(to)), ".")
	if strings.HasSuffix(d, "@"+cfg.Domain) {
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
	return withOwner(cfg, func(db *DB, key []byte) error {
		alias, err := db.AdminAlias(key, strings.TrimSpace(*to), restore)
		if err == nil {
			fmt.Printf("%s@%s\n", alias, cfg.Domain)
		}
		return err
	})
}

func cmdOff(cfg config, args []string) error {
	if len(args) != 1 {
		return errors.New("off <alias>")
	}
	a, ok := normalizeAlias(args[0])
	if !ok {
		return ErrUnknown
	}
	return withOwner(cfg, func(db *DB, key []byte) error {
		err := db.AdminOff(key, a)
		if err == nil {
			fmt.Println("Gelöscht.")
		}
		return err
	})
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
	return withOwner(cfg, func(db *DB, key []byte) error {
		err := db.AdminRetarget(key, a, strings.TrimSpace(*to))
		if err == nil {
			fmt.Println("Ziel geändert.")
		}
		return err
	})
}

func cmdCheck(cfg config, args []string) error {
	if len(args) != 1 {
		return errors.New("check <alias>")
	}
	a, ok := normalizeAlias(args[0])
	if !ok {
		return ErrUnknown
	}
	db, err := OpenDB(cfg.Data)
	if err != nil {
		return err
	}
	defer db.Close()
	target, found := db.Lookup(a)
	if !found {
		return ErrUnknown
	}
	fmt.Println(target)
	return nil
}

func cmdOwner(cfg config, args []string) error {
	switch {
	case len(args) == 1 && args[0] == "add":
		return withOwner(cfg, func(db *DB, key []byte) error {
			nk, slot, err := db.AddOwner3(key)
			if err != nil {
				return err
			}
			fmt.Printf("Owner-Platz %d. Neuer Owner-Key (nur jetzt sichtbar):\n%s\n", slot, base64.StdEncoding.EncodeToString(nk))
			clear(nk)
			return nil
		})
	case len(args) == 2 && args[0] == "off":
		slot, err := strconv.Atoi(args[1])
		if err != nil {
			return errors.New("owner off <platz>")
		}
		return withOwner(cfg, func(db *DB, key []byte) error {
			err := db.RemoveOwner3(key, slot)
			if err == nil {
				fmt.Println("Owner entfernt.")
			}
			return err
		})
	}
	return errors.New("owner add | owner off <platz>")
}

// cmdAccount legt ein Konto für einen bekannten Schlüssel an, z. B. für bisherige iPhone-Nutzer.
// Der Schlüssel kommt als eine Zeile im authorized_keys-Format, Leerzeichen getrennt in einem Argument.
func cmdAccount(cfg config, args []string) error {
	if len(args) != 3 {
		return errors.New(`account "<ssh-ed25519 AAAA…>" <adresse> <guthaben>`)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(args[0]))
	if err != nil {
		return fmt.Errorf("schlüssel: %w", err)
	}
	if !strongKey(pub) {
		return errors.New("schlüssel zu schwach")
	}
	addr, ok := normAddr(args[1])
	if !ok {
		return errors.New("ungültige adresse")
	}
	n, err := strconv.ParseUint(args[2], 10, 16)
	if err != nil {
		return errors.New("guthaben: zahl")
	}
	return withOwner(cfg, func(db *DB, key []byte) error {
		err := db.AdminAccount(key, pub.Marshal(), addr, uint32(n))
		if err == nil {
			fmt.Println("Konto angelegt.")
		}
		return err
	})
}

// ---------- Admin-Gutscheine (auf dem Mac) ----------

func cmdVoucherKey(args []string) error {
	if len(args) != 1 {
		return errors.New("voucher-key <datei>")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f, err := os.OpenFile(args[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	fmt.Fprintln(f, base64.StdEncoding.EncodeToString(priv.Seed()))
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Println("MAILCOVER_VOUCHER_PUB=" + base64.StdEncoding.EncodeToString(pub))
	return nil
}

func cmdVoucher(args []string) error {
	if len(args) != 3 {
		return errors.New("voucher <datei> <aliasse> <tage>")
	}
	b, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("kein Gutschein-Schlüssel")
	}
	n, err1 := strconv.ParseUint(args[1], 10, 16)
	days, err2 := strconv.Atoi(args[2])
	if err1 != nil || err2 != nil || n == 0 || days < 1 || days > maxAdminDays {
		return fmt.Errorf("voucher <datei> <aliasse> <tage>, höchstens %d Tage", maxAdminDays)
	}
	fmt.Println(SignAdminVoucher(ed25519.NewKeyFromSeed(seed), uint16(n), time.Now().AddDate(0, 0, days)))
	return nil
}
