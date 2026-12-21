package push

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/pull"
	"github.com/DGTL-Solutions/mailcover/internal/testutil"
)

func p8(t *testing.T) ([]byte, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), k
}

// fakeAPNs answers like Apple and checks every request like Apple would.
type fakeAPNs struct {
	t      *testing.T
	pub    *ecdsa.PublicKey
	mu     sync.Mutex
	paths  []string
	jwts   []string
	answer func(token string) (int, string)
}

func (f *fakeAPNs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 2 {
		f.t.Errorf("APNs needs HTTP/2, got %s", r.Proto)
	}
	if r.Method != http.MethodPost || r.Header.Get("apns-topic") != "de.mailcover.app" || r.Header.Get("apns-push-type") != "alert" ||
		r.Header.Get("apns-priority") != "10" || r.Header.Get("apns-collapse-id") != "pull" || r.Header.Get("apns-expiration") == "" {
		f.t.Errorf("headers %v", r.Header)
	}
	body, _ := io.ReadAll(r.Body)
	var payload struct {
		Aps struct {
			Alert   struct{ Title, Body string }
			Mutable int `json:"mutable-content"`
		}
	}
	if json.Unmarshal(body, &payload) != nil || payload.Aps.Mutable != 1 || payload.Aps.Alert.Body != "New mail" {
		f.t.Errorf("payload %s", body)
	}
	jwt := strings.TrimPrefix(r.Header.Get("authorization"), "bearer ")
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		f.t.Fatalf("jwt %q", jwt)
	}
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(f.pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		f.t.Error("bad signature")
	}
	if string(h) != `{"alg":"ES256","kid":"KEYID12345"}` || !strings.Contains(string(c), `"iss":"TEAMID1234"`) {
		f.t.Errorf("jwt %s %s", h, c)
	}
	token := strings.TrimPrefix(r.URL.Path, "/3/device/")
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path)
	f.jwts = append(f.jwts, jwt)
	answer := f.answer
	f.mu.Unlock()
	code, reason := http.StatusOK, ""
	if answer != nil {
		code, reason = answer(token)
	}
	w.WriteHeader(code)
	if reason != "" {
		json.NewEncoder(w).Encode(map[string]string{"reason": reason})
	}
}

func newFake(t *testing.T) (*Client, *fakeAPNs) {
	key, k := p8(t)
	f := &fakeAPNs{t: t, pub: &k.PublicKey}
	srv := httptest.NewUnstartedServer(f)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c, err := New(key, "KEYID12345", "TEAMID1234", "de.mailcover.app")
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	c.Production, c.Sandbox = srv.URL, srv.URL+"/sandbox"
	return c, f
}

func TestNewRejects(t *testing.T) {
	key, _ := p8(t)
	if _, err := New([]byte("nonsense"), "KEYID12345", "TEAMID1234", "x"); err == nil {
		t.Error("no PEM accepted")
	}
	if _, err := New(key, "short", "TEAMID1234", "x"); err == nil {
		t.Error("short key ID accepted")
	}
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k384)
	if _, err := New(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), "KEYID12345", "TEAMID1234", "x"); err == nil {
		t.Error("P-384 accepted")
	}
}

func TestSend(t *testing.T) {
	c, f := newFake(t)
	token := []byte{0xde, 0xad, 0xbe, 0xef}
	if err := c.Send(context.Background(), pull.Push{Token: token}); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(context.Background(), pull.Push{Token: token, Sandbox: true}); err != nil {
		t.Fatal(err)
	}
	if f.paths[0] != "/3/device/deadbeef" || f.paths[1] != "/sandbox/3/device/deadbeef" {
		t.Fatal(f.paths)
	}
	if f.jwts[0] != f.jwts[1] {
		t.Fatal("provider token not reused")
	}
	// Gone for good
	for _, a := range [][2]any{{http.StatusGone, "Unregistered"}, {http.StatusBadRequest, "BadDeviceToken"}, {http.StatusBadRequest, "DeviceTokenNotForTopic"}} {
		f.answer = func(string) (int, string) { return a[0].(int), a[1].(string) }
		if err := c.Send(context.Background(), pull.Push{Token: token}); !errors.Is(err, ErrGone) {
			t.Errorf("%v: %v", a, err)
		}
	}
	// A refused provider token is made again
	f.answer = func(string) (int, string) { return http.StatusForbidden, "ExpiredProviderToken" }
	if err := c.Send(context.Background(), pull.Push{Token: token}); err == nil || errors.Is(err, ErrGone) {
		t.Fatal(err)
	}
	f.answer = nil
	if err := c.Send(context.Background(), pull.Push{Token: token}); err != nil {
		t.Fatal(err)
	}
	if f.jwts[len(f.jwts)-1] == f.jwts[0] {
		t.Fatal("provider token not renewed")
	}
	// And after its life, too
	c.mu.Lock()
	c.jwtAt = time.Now().Add(-tokenLife - time.Minute)
	last := c.jwt
	c.mu.Unlock()
	c.Send(context.Background(), pull.Push{Token: token})
	if f.jwts[len(f.jwts)-1] == last {
		t.Fatal("old provider token used")
	}
}

type countClient struct {
	n    atomic.Int32
	gone atomic.Bool
}

func (c *countClient) Send(_ context.Context, p pull.Push) error {
	c.n.Add(1)
	if c.gone.Load() {
		return ErrGone
	}
	return nil
}

func TestNotifier(t *testing.T) {
	old := Window
	Window = 200 * time.Millisecond
	t.Cleanup(func() { Window = old })
	db, _ := testutil.NewTestDB(t)
	b := &pull.Boxes{Dir: t.TempDir(), DB: db}
	k := testutil.PullKey()
	day := uint32(time.Now().Unix() / 86400)
	b.Sync("box", k, day)
	b.Sync("quiet", k, day)
	tok, _ := hex.DecodeString("00112233")
	if err := b.SetPush("box", k, pull.Push{Token: tok}); err != nil {
		t.Fatal(err)
	}
	c := &countClient{}
	n := &Notifier{Client: c, Boxes: b}
	dir := db.BoxDir("box")
	wait := func(want int32) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for c.n.Load() != want && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := c.n.Load(); got != want {
			t.Fatalf("pushes: %d, want %d", got, want)
		}
	}
	// Three mails at once: one push now, one at the end of the window for the rest
	n.Stored(dir)
	n.Stored(dir)
	n.Stored(dir)
	wait(1)
	time.Sleep(Window + 100*time.Millisecond)
	wait(2)
	// A mailbox without a registration costs nothing
	n.Stored(db.BoxDir("quiet"))
	time.Sleep(50 * time.Millisecond)
	wait(2)
	// Apple says gone: the registration is removed
	time.Sleep(Window)
	c.gone.Store(true)
	n.Stored(dir)
	wait(3)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := b.PushFor(dir, time.Now()); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("gone token kept")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A failed connection must not put the device token into the log.
func TestSendErrorHidesToken(t *testing.T) {
	c, _ := newFake(t)
	c.Production = "https://127.0.0.1:1"
	err := c.Send(context.Background(), pull.Push{Token: []byte{0xde, 0xad, 0xbe, 0xef}})
	if err == nil || strings.Contains(err.Error(), "deadbeef") {
		t.Fatalf("%v", err)
	}
}
