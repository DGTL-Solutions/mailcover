// Command mailcover: mail aliases without readable data. One program, no database, no logs, no queue.
//
// For commands see usage().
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

	"github.com/DGTL-Solutions/mailcover/internal/api"
	"github.com/DGTL-Solutions/mailcover/internal/appstore"
	"github.com/DGTL-Solutions/mailcover/internal/devicecheck"
	"github.com/DGTL-Solutions/mailcover/internal/dkim"
	"github.com/DGTL-Solutions/mailcover/internal/limits"
	"github.com/DGTL-Solutions/mailcover/internal/pay"
	"github.com/DGTL-Solutions/mailcover/internal/pull"
	"github.com/DGTL-Solutions/mailcover/internal/push"
	"github.com/DGTL-Solutions/mailcover/internal/relay"
	"github.com/DGTL-Solutions/mailcover/internal/smtpd"
	"github.com/DGTL-Solutions/mailcover/internal/sshd"
	"github.com/DGTL-Solutions/mailcover/internal/store"
	"github.com/DGTL-Solutions/mailcover/internal/syncclient"
	"github.com/DGTL-Solutions/mailcover/internal/tlsutil"
)

// commit and release are set by deploy/release.sh: -ldflags "-X main.commit=<hash> -X main.release=<tag>"
var commit, release = "dev", "dev"

type config struct {
	Domain    string
	Hostname  string
	SSHHost   string
	Data      string
	Listen    string
	SSHListen string
	TorListen string
	APIListen string
	APIHost   string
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
		APIListen: os.Getenv("MAILCOVER_API_LISTEN"),
		Admin:     os.Getenv("MAILCOVER_ADMIN"),
	}
	if c.Domain == "" {
		return c, errors.New("MAILCOVER_DOMAIN missing (e.g. mailcover.de)")
	}
	c.Hostname = strings.ToLower(env("MAILCOVER_HOSTNAME", "mx."+c.Domain))
	c.SSHHost = strings.ToLower(env("MAILCOVER_SSH_HOST", "ssh."+c.Domain))
	c.APIHost = strings.ToLower(env("MAILCOVER_API_HOST", "api."+c.Domain))
	c.CertFile = filepath.Join(c.Data, "tls.crt")
	c.KeyFile = filepath.Join(c.Data, "tls.key")
	return c, nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	// No configuration needed, these run on the Mac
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
		fail(syncclient.Run(args))
		return
	case "nodeproxy":
		fail(pay.RunNodeProxy(args))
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
		err = withOwner(cfg, func(db *store.DB, key []byte) error {
			n, err := db.MigrateV1(key)
			if err == nil {
				fmt.Printf("%d aliases imported from v1, aliases.bin deleted.\n", n)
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
		err = withOwner(cfg, func(db *store.DB, _ []byte) error {
			a, c, v, cr := db.Stats()
			fmt.Printf("aliases %d/%d, accounts+keys %d/%d, vouchers %d/%d, open credit %d\n", a, db.Capacity(), c, store.NumAccts, v, store.NumVouchers, cr)
			return nil
		})
	case "grow":
		err = cmdGrow(cfg, args)
	default:
		usage()
	}
	fail(err)
}

// cmdGrow enlarges the alias area while the server keeps running.
func cmdGrow(cfg config, args []string) error {
	if len(args) != 1 {
		usage()
	}
	n, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	return withOwner(cfg, func(db *store.DB, _ []byte) error {
		if err := db.Grow(n); err != nil {
			return err
		}
		fmt.Printf("%d alias slots now.\n", db.Capacity())
		return nil
	})
}

func usage() {
	fmt.Fprint(os.Stderr, `mailcover

  serve                            start the SMTP, SSH and API service
  init                             create file, dk, TLS and host keys (once)                     (owner key)
  migrate                          import aliases from aliases.bin (v1)                          (owner key)
  dns [ipv4] [ipv6]                print DNS records
  new --to target@x.de [alias]     alias to any target, without account; with alias: restore it (owner key)
  off <alias>                      delete alias                                                  (owner key)
  to <alias> --to new@x.de         change target                                                 (owner key)
  check <alias>                    show target
  owner add | owner off <slot>     generate or remove an owner key                               (owner key)
  account <key> <address> <n>      create account with confirmed address and n credits           (owner key)
  grow <slots>                     more alias slots, steps of 65536, no restart needed            (owner key)
  stats                            used slots and open credit                                    (owner key)
  version                          commit and SHA-256 of this program

  On the Mac, without the file:
  voucher-key <file>               create key pair for admin vouchers
  voucher <file> <n> <days>        admin voucher for n aliases, valid for days

  For users:
  sync [-i key] [-host h] <maildir> fetch pull mails, decrypt, put into the Maildir, delete

Environment: MAILCOVER_DOMAIN, MAILCOVER_HOSTNAME, MAILCOVER_SSH_HOST, MAILCOVER_DATA, MAILCOVER_LISTEN,
             MAILCOVER_SSH_LISTEN, MAILCOVER_TOR_LISTEN, MAILCOVER_ADMIN, MAILCOVER_DNS, MAILCOVER_OWNER_KEY ("-" = stdin),
             MAILCOVER_XMR_ADDRESS, MAILCOVER_XMR_NET, MAILCOVER_PRICE, MAILCOVER_PRICE_PREV,
             MAILCOVER_PRICE_PREV_UNTIL, MAILCOVER_WALLET1, MAILCOVER_WALLET2, MAILCOVER_VOUCHER_PUB,
             MAILCOVER_PULL (directory of the pull mailboxes, empty = pull off),
             MAILCOVER_API_LISTEN (HTTPS API for password managers, e.g. :443, empty = off), MAILCOVER_API_HOST,
             MAILCOVER_ACME_DIRECTORY (empty = Let's Encrypt)
`)
	os.Exit(2)
}

func fail(err error) {
	if err == nil {
		return
	}
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

// version returns the commit and SHA-256 of the running binary.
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
		return fmt.Errorf("TLS key missing, run `mailcover init` first: %w", err)
	}
	db, err := store.OpenDB(cfg.Data)
	if err != nil {
		return err
	}
	defer db.Close()
	codes := limits.NewCodes()
	var res *net.Resolver
	if a := os.Getenv("MAILCOVER_DNS"); a != "" {
		res = relay.LocalResolver(a)
	}
	txt := net.DefaultResolver.LookupTXT
	if res != nil {
		txt = relay.RetryTXT(res.LookupTXT)
	}
	var boxes *pull.Boxes
	if d := os.Getenv("MAILCOVER_PULL"); d != "" {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		boxes = &pull.Boxes{Dir: d, DB: db}
		if c := loadPush(cfg.Data); c != nil {
			n := &push.Notifier{Client: c, Boxes: boxes, Log: func(s string) { fmt.Fprintln(os.Stderr, "push:", s) }}
			boxes.OnStore = n.Stored
		}
	}
	srv := &smtpd.Server{
		Boxes:    boxes,
		Hostname: cfg.Hostname,
		Domain:   cfg.Domain,
		Admin:    cfg.Admin,
		// In TLS 1.3 Go offers the hybrid post-quantum key exchange X25519MLKEM768 by default
		TLS:   &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		Relay: relay.NewRelay(cfg.Hostname, cfg.Domain, res),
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
	errc := make(chan error, 4)
	go func() { errc <- srv.Serve(l) }()

	// One daily counter for both SSH listeners and the API: 20 new aliases a day per account, whichever way.
	perDay := limits.NewWindow(24 * time.Hour)
	apiURL := ""
	if cfg.APIListen != "" {
		al, err := listen(cfg.APIListen)
		if err != nil {
			return err
		}
		certs := &api.Certs{Host: cfg.APIHost, Dir: filepath.Join(cfg.Data, "acme"), Directory: os.Getenv("MAILCOVER_ACME_DIRECTORY"),
			Log: func(err error) { fmt.Fprintln(os.Stderr, "api certificate:", err) }}
		go certs.Run(ctx)
		a := &api.Server{DB: db, Domain: cfg.Domain, Host: cfg.APIHost, PerDay: perDay}
		go func() { errc <- a.Serve(al, certs) }()
		apiURL = "https://" + cfg.APIHost
	}

	if cfg.SSHListen != "" || cfg.TorListen != "" {
		keys, err := sshd.LoadHostKeys(cfg.Data)
		if err != nil {
			return err
		}
		payments, err := loadPay()
		if err != nil {
			return err
		}
		if payments != nil && payments.Address != "" {
			payments.Euro = &pay.EuroPrices{DB: db}
			go payments.Euro.Run(ctx)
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
			d := &sshd.SSHD{DB: db, Pay: payments, Codes: codes, Domain: cfg.Domain, Host: cfg.SSHHost, Version: version(), Keys: keys, Tor: a.tor, Boxes: boxes, Apple: loadApple(), API: apiURL, PerDay: perDay,
				Push: boxes != nil && boxes.OnStore != nil, Free: loadFree(cfg.Data)}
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

// loadApple: in-app purchases from the iOS app, when MAILCOVER_APPLE_BUNDLE names it. MAILCOVER_APPLE_SANDBOX=1 also
// takes TestFlight purchases, which cost nothing: for testing only.
func loadApple() *appstore.Verifier {
	b := os.Getenv("MAILCOVER_APPLE_BUNDLE")
	if b == "" {
		return nil
	}
	v := appstore.New(b, map[string]uint32{
		// Unfinished purchases from older builds keep their original entitlement.
		b + ".credits20": 20, b + ".credits100": 100,
		b + ".aliases100": 100, b + ".aliases500": 500,
	}, os.Getenv("MAILCOVER_APPLE_SANDBOX") == "1")
	v.Pull = map[string]bool{b + ".pull1y": true}
	return v
}

// loadFree: free aliases for the iOS app, when MAILCOVER_DEVICECHECK=<key ID>:<team ID> is set and the
// DeviceCheck key from the developer account lies in devicecheck.p8 in the data directory.
func loadFree(data string) sshd.DeviceCheck {
	v := os.Getenv("MAILCOVER_DEVICECHECK")
	if v == "" {
		return nil
	}
	keyID, teamID, _ := strings.Cut(v, ":")
	p8, err := os.ReadFile(filepath.Join(data, "devicecheck.p8"))
	if err == nil {
		var c *devicecheck.Client
		if c, err = devicecheck.New(p8, keyID, teamID); err == nil {
			return c
		}
	}
	fmt.Fprintln(os.Stderr, "free aliases off:", err)
	return nil
}

// loadPush: notifications for new pull mail to the iOS app, when MAILCOVER_APNS=<key ID>:<team ID> is set and the
// APNs key from the developer account lies in apns.p8 in the data directory. A broken setting only turns push off:
// mail keeps flowing.
func loadPush(data string) *push.Client {
	v, topic := os.Getenv("MAILCOVER_APNS"), os.Getenv("MAILCOVER_APPLE_BUNDLE")
	if v == "" {
		return nil
	}
	keyID, teamID, _ := strings.Cut(v, ":")
	p8, err := os.ReadFile(filepath.Join(data, "apns.p8"))
	if err == nil {
		var c *push.Client
		if c, err = push.New(p8, keyID, teamID, topic); err == nil {
			return c
		}
	}
	fmt.Fprintln(os.Stderr, "push off:", err)
	return nil
}

// loadPay reads the payment settings from the environment. Without address and prices nothing is sold.
// The wallet credentials are in wallet-login in the data directory (user:pass), not in the environment.
func loadPay() (*pay.Pay, error) {
	var adminPub ed25519.PublicKey
	if v := os.Getenv("MAILCOVER_VOUCHER_PUB"); v != "" {
		k, err := pay.ParseEd25519Pub(v)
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
		return &pay.Pay{AdminPub: adminPub}, nil
	}
	p := &pay.Pay{Address: addr, Net: pay.Mainnet, AdminPub: adminPub}
	if os.Getenv("MAILCOVER_XMR_NET") == "stagenet" {
		p.Net = pay.Stagenet
	}
	var err error
	if p.Prices.Now, err = pay.ParsePrices(os.Getenv("MAILCOVER_PRICE")); err != nil {
		return nil, err
	}
	if v := os.Getenv("MAILCOVER_PRICE_PREV"); v != "" {
		if p.Prices.Prev, err = pay.ParsePrices(v); err != nil {
			return nil, err
		}
		if p.Prices.PrevUntil, err = time.Parse("2006-01-02", os.Getenv("MAILCOVER_PRICE_PREV_UNTIL")); err != nil {
			return nil, errors.New("MAILCOVER_PRICE_PREV_UNTIL: YYYY-MM-DD")
		}
	}
	if _, err := pay.IntegratedAddress(addr, p.Net, [8]byte{}); err != nil {
		return nil, fmt.Errorf("MAILCOVER_XMR_ADDRESS: %w", err)
	}
	login, err := os.ReadFile(filepath.Join(env("MAILCOVER_DATA", "/data"), "wallet-login"))
	if err != nil {
		return nil, fmt.Errorf("wallet-login missing: %w", err)
	}
	user, pass, _ := strings.Cut(strings.TrimSpace(string(login)), ":")
	for i, k := range []string{"MAILCOVER_WALLET1", "MAILCOVER_WALLET2"} {
		u := os.Getenv(k)
		if u == "" {
			return nil, errors.New(k + " missing")
		}
		p.Wallets[i] = &pay.Wallet{URL: u, User: user, Pass: pass}
	}
	return p, nil
}

// ---------- Administration ----------

// ownerKey reads MAILCOVER_OWNER_KEY. With the value "-" the key comes via stdin,
// so it shows up neither in process lists nor in sudo logs.
func ownerKey() ([]byte, error) {
	v := os.Getenv("MAILCOVER_OWNER_KEY")
	if v == "-" {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return nil, errors.New("owner key expected on stdin")
		}
		v = line
	}
	return store.ParseOwnerKey(v)
}

func withOwner(cfg config, fn func(db *store.DB, key []byte) error) error {
	key, err := ownerKey()
	if err != nil {
		return err
	}
	defer clear(key)
	db, err := store.OpenDB(cfg.Data)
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
	if _, err := os.Stat(filepath.Join(cfg.Data, store.DBFile)); err == nil {
		fmt.Println("mailcover.bin already exists, nothing overwritten.")
	} else {
		// With MAILCOVER_OWNER_KEY the owner supplies the key (derived from their SSH key,
		// see deploy/mc). Otherwise a random one is generated and shown once.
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
		if err := store.CreateDB(cfg.Data, key); err != nil {
			return err
		}
		fmt.Printf("mailcover.bin created: %d bytes, all random.\n", store.DB3Len)
		if !given {
			fmt.Printf("\nOWNER KEY (visible only now, not stored on the server):\n\n  MAILCOVER_OWNER_KEY=%s\n\n",
				base64.StdEncoding.EncodeToString(key))
		}
		clear(key)
	}
	if _, err := os.Stat(cfg.CertFile); err == nil {
		fmt.Println("TLS key already exists.")
	} else if err := tlsutil.WriteSelfSigned(cfg.CertFile, cfg.KeyFile, cfg.Hostname); err != nil {
		return err
	} else {
		fmt.Println("TLS key generated (self-signed, pinned via DANE/TLSA).")
	}
	keys, err := sshd.LoadHostKeys(cfg.Data)
	if err != nil {
		return err
	}
	for _, k := range keys {
		fmt.Println("SSH host key:", ssh.FingerprintSHA256(k.PublicKey()))
	}
	fmt.Println("\nNext: mailcover dns")
	return nil
}

// notOwn rejects targets in our own domain, otherwise a mail would loop.
func (cfg config) notOwn(to string) error {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(to)), ".")
	if strings.HasSuffix(d, "@"+cfg.Domain) {
		return errors.New("own aliases are not allowed as target")
	}
	return nil
}

func cmdNew(cfg config, args []string) error {
	fs := flag.NewFlagSet("new", flag.ExitOnError)
	to := fs.String("to", "", "target address")
	fs.Parse(args)
	if *to == "" || fs.NArg() > 1 {
		return errors.New("new --to target@example.org [alias]")
	}
	if err := cfg.notOwn(*to); err != nil {
		return err
	}
	var restore string
	if fs.NArg() == 1 {
		a, ok := store.NormalizeAlias(fs.Arg(0))
		if !ok {
			return errors.New("invalid alias")
		}
		restore = a
	}
	return withOwner(cfg, func(db *store.DB, key []byte) error {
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
	a, ok := store.NormalizeAlias(args[0])
	if !ok {
		return store.ErrUnknown
	}
	return withOwner(cfg, func(db *store.DB, key []byte) error {
		err := db.AdminOff(key, a)
		if err == nil {
			fmt.Println("Deleted.")
		}
		return err
	})
}

func cmdTo(cfg config, args []string) error {
	if len(args) < 1 {
		return errors.New("to <alias> --to new@example.org")
	}
	fs := flag.NewFlagSet("to", flag.ExitOnError)
	to := fs.String("to", "", "new target address")
	fs.Parse(args[1:])
	a, ok := store.NormalizeAlias(args[0])
	if !ok {
		return store.ErrUnknown
	}
	if *to == "" {
		return errors.New("--to missing")
	}
	if err := cfg.notOwn(*to); err != nil {
		return err
	}
	return withOwner(cfg, func(db *store.DB, key []byte) error {
		err := db.AdminRetarget(key, a, strings.TrimSpace(*to))
		if err == nil {
			fmt.Println("Target changed.")
		}
		return err
	})
}

func cmdCheck(cfg config, args []string) error {
	if len(args) != 1 {
		return errors.New("check <alias>")
	}
	a, ok := store.NormalizeAlias(args[0])
	if !ok {
		return store.ErrUnknown
	}
	db, err := store.OpenDB(cfg.Data)
	if err != nil {
		return err
	}
	defer db.Close()
	target, found := db.Lookup(a)
	if !found {
		return store.ErrUnknown
	}
	fmt.Println(target)
	return nil
}

func cmdOwner(cfg config, args []string) error {
	switch {
	case len(args) == 1 && args[0] == "add":
		return withOwner(cfg, func(db *store.DB, key []byte) error {
			nk, slot, err := db.AddOwner3(key)
			if err != nil {
				return err
			}
			fmt.Printf("Owner slot %d. New owner key (visible only now):\n%s\n", slot, base64.StdEncoding.EncodeToString(nk))
			clear(nk)
			return nil
		})
	case len(args) == 2 && args[0] == "off":
		slot, err := strconv.Atoi(args[1])
		if err != nil {
			return errors.New("owner off <slot>")
		}
		return withOwner(cfg, func(db *store.DB, key []byte) error {
			err := db.RemoveOwner3(key, slot)
			if err == nil {
				fmt.Println("Owner removed.")
			}
			return err
		})
	}
	return errors.New("owner add | owner off <slot>")
}

// cmdAccount creates an account for a known key, e.g. for existing iPhone users.
// The key comes as one line in authorized_keys format, space separated, in a single argument.
func cmdAccount(cfg config, args []string) error {
	if len(args) != 3 {
		return errors.New(`account "<ssh-ed25519 AAAA…>" <address> <credit>`)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(args[0]))
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	if !sshd.StrongKey(pub) {
		return errors.New("key too weak")
	}
	addr, ok := dkim.NormAddr(args[1])
	if !ok {
		return errors.New("invalid address")
	}
	n, err := strconv.ParseUint(args[2], 10, 16)
	if err != nil {
		return errors.New("credit: number")
	}
	return withOwner(cfg, func(db *store.DB, key []byte) error {
		err := db.AdminAccount(key, pub.Marshal(), addr, uint32(n))
		if err == nil {
			fmt.Println("Account created.")
		}
		return err
	})
}

// ---------- Admin vouchers (on the Mac) ----------

func cmdVoucherKey(args []string) error {
	if len(args) != 1 {
		return errors.New("voucher-key <file>")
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
		return errors.New("voucher <file> <aliases> <days>")
	}
	b, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("not a voucher key")
	}
	n, err1 := strconv.ParseUint(args[1], 10, 16)
	days, err2 := strconv.Atoi(args[2])
	if err1 != nil || err2 != nil || n == 0 || days < 1 || days > pay.MaxAdminDays {
		return fmt.Errorf("voucher <file> <aliases> <days>, at most %d days", pay.MaxAdminDays)
	}
	fmt.Println(pay.SignAdminVoucher(ed25519.NewKeyFromSeed(seed), uint16(n), time.Now().AddDate(0, 0, days)))
	return nil
}
