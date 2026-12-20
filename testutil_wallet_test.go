package main

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeWallet behaves like epee (contrib/epee/src/http_auth.cpp): one session, nc must
// match the counter exactly, otherwise 401 with a new nonce (stale=true for a valid response).
type fakeWallet struct {
	t          *testing.T
	user, pass string
	md5Only    bool

	mu       sync.Mutex
	nonce    string
	counter  uint32
	ncSeen   []uint32
	algos    []string
	unauth   int
	stale    int
	calls    map[string]int
	params   map[string]json.RawMessage
	height   uint64
	payments string // JSON list
	trans    string // JSON list, "" = field missing (epee omits empty lists)
	huge     int    // >0: this many bytes of junk in the result
	rpcErr   bool
}

func newFakeWallet(t *testing.T) (*fakeWallet, *Wallet) {
	f := &fakeWallet{t: t, user: "mc", pass: "secret", calls: map[string]int{}, params: map[string]json.RawMessage{}, nonce: "n0", payments: "[]"}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, &Wallet{URL: srv.URL, User: "mc", Pass: "secret"}
}

func (f *fakeWallet) newNonce() {
	var b [16]byte
	rand.Read(b[:])
	f.nonce = hex.EncodeToString(b[:]) + "+/="
	f.counter = 0
}

// expire discards the nonce, as after a wallet restart.
func (f *fakeWallet) expire() {
	f.mu.Lock()
	f.newNonce()
	f.mu.Unlock()
}

func (f *fakeWallet) challenge(w http.ResponseWriter, stale bool) {
	f.unauth++
	if stale {
		f.stale++
	}
	f.counter = 0
	f.newNonce()
	algos := []string{"SHA-256-sess", "SHA-256", "MD5-sess", "MD5"}
	if f.md5Only {
		algos = algos[2:]
	}
	for _, a := range algos {
		w.Header().Add("WWW-Authenticate", fmt.Sprintf(`Digest qop="auth",algorithm=%s,realm="monero-rpc",nonce="%s",stale=%t`, a, f.nonce, stale))
	}
	w.WriteHeader(http.StatusUnauthorized)
	io.WriteString(w, "<html><body><h1>401 Unauthorized</h1></body></html>")
}

func (f *fakeWallet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method != http.MethodPost || r.URL.Path != "/json_rpc" {
		http.NotFound(w, r)
		return
	}
	auth := r.Header.Get("Authorization")
	if auth == "" {
		f.challenge(w, false)
		return
	}
	f.counter++
	scheme, rest, _ := strings.Cut(auth, " ")
	p := digestFields(rest)
	var h func() hash.Hash
	switch p["algorithm"] {
	case "MD5", "":
		h = md5.New
	case "SHA-256":
		if !f.md5Only {
			h = sha256.New
		}
	}
	valid := scheme == "Digest" && h != nil && p["uri"] == r.URL.RequestURI() && p["username"] == f.user &&
		p["qop"] == "auth" && p["realm"] == "monero-rpc" &&
		p["response"] == digestHex(h, digestHex(h, f.user, "monero-rpc", f.pass), p["nonce"], p["nc"], p["cnonce"], p["qop"], digestHex(h, r.Method, p["uri"]))
	if !valid {
		f.challenge(w, false)
		return
	}
	nc, err := strconv.ParseUint(p["nc"], 16, 32)
	if p["nonce"] != f.nonce || err != nil || uint32(nc) != f.counter || len(p["nc"]) != 8 {
		f.challenge(w, true)
		return
	}
	f.ncSeen = append(f.ncSeen, uint32(nc))
	f.algos = append(f.algos, p["algorithm"])

	var req struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      string          `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.JSONRPC != "2.0" {
		f.t.Errorf("broken request: %v", err)
		return
	}
	f.calls[req.Method]++
	f.params[req.Method] = req.Params
	var result string
	switch req.Method {
	case "get_height":
		result = fmt.Sprintf(`{"height":%d}`, f.height)
	case "get_bulk_payments":
		result = `{"payments":` + f.payments + `}`
	case "incoming_transfers":
		if f.trans == "" {
			result = `{}`
		} else {
			result = `{"transfers":` + f.trans + `}`
		}
	default:
		result = "null"
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case f.rpcErr:
		fmt.Fprintf(w, `{"error":{"code":-13,"message":"No wallet file"},"id":"%s","jsonrpc":"2.0"}`, req.ID)
	case f.huge > 0:
		fmt.Fprintf(w, `{"id":"%s","jsonrpc":"2.0","result":{"height":1,"pad":"%s"}}`, req.ID, strings.Repeat("x", f.huge))
	default:
		fmt.Fprintf(w, `{"id":"%s","jsonrpc":"2.0","result":%s}`, req.ID, result)
	}
}

func bulkJSON(pid, tx string, amount, height, unlock uint64, minor int) string {
	return fmt.Sprintf(`{"address":"55LTR8KniP4LQGJSPtbYDacR7dz8RBFnsfAKMaMuwUNYX6aQbBcovzDPyrQF9KXF9tVU6Xk3K8no1BywnJX6GvZX8yJsXvt","amount":%d,"block_height":%d,"locked":false,"payment_id":"%s","subaddr_index":{"major":0,"minor":%d},"tx_hash":"%s","unlock_time":%d}`,
		amount, height, pid, minor, tx, unlock)
}
