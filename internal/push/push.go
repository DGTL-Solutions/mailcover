// Package push tells the iPhone app that pull mail is waiting, through Apple's push service (APNs).
package push

// What goes to Apple: the device token, the app's bundle ID and a fixed text ("New mail"). Nothing about the mail:
// no sender, no subject, no alias, no size. The app fetches and decrypts the mail itself and, if the person wants,
// replaces the text with sender and subject on the phone (docs/design.md, section 17).
//
// Apple learns that this server woke this device at this time. That is the price of an immediate notification and why
// it is opt-in.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/pull"
)

const (
	production = "https://api.push.apple.com"
	sandbox    = "https://api.sandbox.push.apple.com"
	// Apple refuses provider tokens older than an hour and too frequent renewals: renew every 40 minutes.
	tokenLife = 40 * time.Minute
	// The notification is dropped by Apple if the phone is off longer than this. The mail waits 72 hours anyway.
	expiry = 24 * time.Hour
	// Pushes in flight at the same time.
	maxInFlight = 8
)

// Window: per mailbox at most one push in this time. A mail that arrives inside it is announced at its end: the app
// fetches everything waiting on every push, so nothing is lost. A variable for tests.
var Window = 10 * time.Second

// Payload is the same for every push: a fixed alert the app's notification extension may rewrite on the phone.
var Payload = []byte(`{"aps":{"alert":{"title":"mailcover","body":"New mail"},"sound":"default","mutable-content":1,"thread-id":"pull"}}`)

// Client sends pushes for one app.
type Client struct {
	KeyID, TeamID, Topic string
	// Base URLs, replaced by tests.
	Production, Sandbox string
	HTTP                *http.Client

	key *ecdsa.PrivateKey

	mu     sync.Mutex
	jwt    string
	jwtAt  time.Time
	jwtErr bool
}

// New reads the APNs signing key (.p8 from the developer account: PKCS #8, P-256).
func New(p8 []byte, keyID, teamID, topic string) (*Client, error) {
	block, _ := pem.Decode(p8)
	if block == nil {
		return nil, errors.New("apns key: no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("apns key: %w", err)
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve.Params().BitSize != 256 {
		return nil, errors.New("apns key: not a P-256 key")
	}
	if len(keyID) != 10 || len(teamID) != 10 || topic == "" {
		return nil, errors.New("apns: key ID and team ID have 10 characters, the topic is the bundle ID")
	}
	return &Client{
		KeyID: keyID, TeamID: teamID, Topic: topic, key: ec,
		Production: production, Sandbox: sandbox,
		HTTP: &http.Client{
			Timeout: 15 * time.Second,
			// APNs speaks only HTTP/2
			Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
				MaxIdleConnsPerHost: 2, IdleConnTimeout: 10 * time.Minute},
		},
	}, nil
}

// providerToken: the ES256 JWT Apple wants in every request, renewed every 40 minutes.
func (c *Client) providerToken(now time.Time) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jwt != "" && now.Sub(c.jwtAt) < tokenLife && !c.jwtErr {
		return c.jwt, nil
	}
	enc := base64.RawURLEncoding
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": c.KeyID})
	claims, _ := json.Marshal(map[string]any{"iss": c.TeamID, "iat": now.Unix()})
	signing := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	c.jwt, c.jwtAt, c.jwtErr = signing+"."+enc.EncodeToString(sig), now, false
	return c.jwt, nil
}

// ErrGone: Apple says the token is no longer valid (app removed, notifications off, other environment).
var ErrGone = errors.New("apns: device token no longer valid")

// Send delivers the fixed notification to one device.
func (c *Client) Send(ctx context.Context, p pull.Push) error {
	now := time.Now()
	jwt, err := c.providerToken(now)
	if err != nil {
		return err
	}
	base := c.Production
	if p.Sandbox {
		base = c.Sandbox
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/3/device/"+hex.EncodeToString(p.Token), bytes.NewReader(Payload))
	if err != nil {
		return err
	}
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("apns-topic", c.Topic)
	req.Header.Set("apns-push-type", "alert")
	req.Header.Set("apns-priority", "10")
	req.Header.Set("apns-expiration", strconv.FormatInt(now.Add(expiry).Unix(), 10))
	// One notification per mailbox on the lock screen while the phone is off, not one per mail
	req.Header.Set("apns-collapse-id", "pull")
	req.Header.Set("content-type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// A *url.Error names the URL, and with it the device token: keep only the cause
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("apns: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var reason struct {
		Reason string `json:"reason"`
	}
	json.Unmarshal(body, &reason)
	switch {
	case resp.StatusCode == http.StatusGone, reason.Reason == "BadDeviceToken", reason.Reason == "DeviceTokenNotForTopic":
		return ErrGone
	case reason.Reason == "ExpiredProviderToken", reason.Reason == "InvalidProviderToken":
		c.mu.Lock()
		c.jwtErr = true // make a new one next time
		c.mu.Unlock()
	}
	return fmt.Errorf("apns: %d %s", resp.StatusCode, reason.Reason)
}

// Notifier connects the pull mailboxes to the client: pull.Boxes.OnStore = n.Stored.
type Notifier struct {
	Client interface {
		Send(context.Context, pull.Push) error
	}
	Boxes *pull.Boxes
	Log   func(string)

	once  sync.Once
	slots chan struct{}
	mu    sync.Mutex
	boxes map[string]*pending
}

type pending struct {
	last    time.Time
	waiting bool // a push is scheduled for the end of the window
}

// Stored is called after every saved pull mail. It never blocks the mail server: the push runs in the background,
// at most one per mailbox and Window.
func (n *Notifier) Stored(dir string) {
	n.once.Do(func() {
		n.slots = make(chan struct{}, maxInFlight)
		n.boxes = map[string]*pending{}
	})
	n.mu.Lock()
	defer n.mu.Unlock()
	p := n.boxes[dir]
	if p == nil {
		p = &pending{}
		n.boxes[dir] = p
	}
	if p.waiting {
		return
	}
	wait := time.Until(p.last.Add(Window))
	if wait <= 0 {
		p.last = time.Now()
		go n.send(dir)
		return
	}
	p.waiting = true
	time.AfterFunc(wait, func() {
		n.mu.Lock()
		p.waiting, p.last = false, time.Now()
		n.mu.Unlock()
		n.send(dir)
	})
}

func (n *Notifier) send(dir string) {
	defer n.forget(dir)
	p, ok := n.Boxes.PushFor(dir, time.Now())
	if !ok {
		return
	}
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	select {
	case n.slots <- struct{}{}:
		defer func() { <-n.slots }()
	case <-t.C:
		n.log("push skipped: too many in flight")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := n.Client.Send(ctx, p)
	if errors.Is(err, ErrGone) {
		n.Boxes.DropPush(dir, p.Token)
		return
	}
	if err != nil {
		n.log(err.Error()) // never the token or the mailbox
	}
}

// forget drops the window state of mailboxes that have been quiet for a while, so the map does not grow.
func (n *Notifier) forget(string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for dir, p := range n.boxes {
		if !p.waiting && time.Since(p.last) > time.Minute {
			delete(n.boxes, dir)
		}
	}
}

func (n *Notifier) log(s string) {
	if n.Log != nil {
		n.Log(s)
	}
}
