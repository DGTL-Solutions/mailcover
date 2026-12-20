package main

// Monero: integrated addresses, payment ID from the voucher and a small client for
// monero-wallet-rpc (read-only, view-only). A payment only counts if two independent
// wallets report it identically.
//
// Burning bug (2018): several outputs with the same output key can only be spent once.
// State of wallet2.cpp (master, process_new_transaction) since PR #4438
// (v0.13.0.2, https://github.com/monero-project/monero/pull/4438,
// https://www.getmonero.org/2018/09/25/a-post-mortum-of-the-burning-bug.html):
//   - A new output with a known key and a smaller or equal amount is ignored,
//     its amount is subtracted from the payment of the new transaction (payment can become 0).
//   - If the new one is larger, it replaces the old entry in m_transfers; the new payment
//     only gets the difference, the old payment stays. Sum = spendable amount.
// So get_bulk_payments already returns cleaned-up amounts, but no output key.
// incoming_transfers returns "pubkey" per output and has exactly one entry per key.
// We attach the key to a payment if the outputs of the same transaction add up to exactly the
// payment amount, and agreed counts each key only once (protection in case a wallet lacks
// the defence). Payments without a matching key still count, their amount is already
// cleaned up. Still to verify on stagenet: two payments with the same key to both
// wallets, compare the results of get_bulk_payments and incoming_transfers.
//
// Important: get_bulk_payments with an empty payment_ids list returns the payment ID as 32-byte hex
// (pod_to_hex(crypto::hash)); the 8-byte ID comes first, the rest is zero.

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"math/bits"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/sha3"
)

// ---------- Base58 (Monero, block-wise) ----------

const b58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// b58Sizes[n] = characters for a block of n bytes.
var b58Sizes = [9]int{0, 2, 3, 5, 6, 7, 9, 10, 11}

var b58Index = func() (t [256]int8) {
	for i := range t {
		t[i] = -1
	}
	for i := range len(b58Alphabet) {
		t[b58Alphabet[i]] = int8(i)
	}
	return t
}()

func b58Encode(data []byte) string {
	var out []byte
	for len(data) > 0 {
		n := min(len(data), 8)
		var num uint64
		for _, c := range data[:n] {
			num = num<<8 | uint64(c)
		}
		blk := make([]byte, b58Sizes[n])
		for i := len(blk) - 1; i >= 0; i-- {
			blk[i] = b58Alphabet[num%58]
			num /= 58
		}
		out = append(out, blk...)
		data = data[n:]
	}
	return string(out)
}

func b58Decode(s string) ([]byte, error) {
	var out []byte
	for len(s) > 0 {
		k := min(len(s), 11)
		n := -1
		for i, sz := range b58Sizes {
			if sz == k {
				n = i
			}
		}
		if n <= 0 {
			return nil, errors.New("base58: invalid block length")
		}
		var num uint64
		for i := range k {
			d := b58Index[s[i]]
			if d < 0 {
				return nil, fmt.Errorf("base58: invalid character %q", s[i])
			}
			hi, lo := bits.Mul64(num, 58)
			if hi != 0 {
				return nil, errors.New("base58: block overflows")
			}
			lo, carry := bits.Add64(lo, uint64(d), 0)
			if carry != 0 {
				return nil, errors.New("base58: block overflows")
			}
			num = lo
		}
		if n < 8 && num>>(8*n) != 0 {
			return nil, errors.New("base58: block overflows")
		}
		for i := n - 1; i >= 0; i-- {
			out = append(out, byte(num>>(8*i)))
		}
		s = s[k:]
	}
	return out, nil
}

// ---------- Addresses ----------

type moneroNet struct{ std, integrated uint64 } // prefixes

var moneroMainnet = moneroNet{18, 19}
var moneroStagenet = moneroNet{24, 25}

func keccak4(b []byte) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(b)
	return h.Sum(nil)[:4]
}

// integratedAddress builds the integrated address from a standard address and a payment ID.
func integratedAddress(std string, net moneroNet, pid [8]byte) (string, error) {
	raw, err := b58Decode(std)
	if err != nil {
		return "", err
	}
	prefix, n := binary.Uvarint(raw)
	if n <= 0 || len(raw) != n+64+4 {
		return "", errors.New("not a standard address")
	}
	body, sum := raw[:len(raw)-4], raw[len(raw)-4:]
	if !bytes.Equal(keccak4(body), sum) {
		return "", errors.New("address: bad checksum")
	}
	if prefix != net.std {
		return "", errors.New("address: wrong network or not a standard address")
	}
	out := binary.AppendUvarint(nil, net.integrated)
	out = append(out, body[n:]...)
	out = append(out, pid[:]...)
	out = append(out, keccak4(out)...)
	return b58Encode(out), nil
}

// paymentID derives the payment ID from the voucher: 8 bytes HKDF-SHA256(voucher, salt "mailcover-v2", info "mailcover/v2/payment-id").
func paymentID(voucher string) [8]byte {
	k, _ := hkdf.Key(sha256.New, []byte(voucher), []byte("mailcover-v2"), "mailcover/v2/payment-id", 8)
	return [8]byte(k)
}

// ---------- monero-wallet-rpc ----------

// walletMaxBody limits every response from the wallet.
var walletMaxBody int64 = 64 << 20 // incoming_transfers grows with every payment

var walletHTTP = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

type Wallet struct {
	URL, User, Pass string
	HTTP            *http.Client // nil = own client with short timeouts

	mu sync.Mutex // monero-wallet-rpc expects nc without gaps, so one request after the other
	dg *digestChallenge
	nc uint32
}

type Payment struct {
	PaymentID [8]byte
	TxHash    string
	Amount    uint64 // Piconero
	Height    uint64
	OutKey    string // output public key, empty if the wallet does not return it
}

type digestChallenge struct {
	realm, nonce, opaque, algo string
	h                          func() hash.Hash
}

// Height returns the wallet's chain height (top block + 1).
func (w *Wallet) Height(ctx context.Context) (uint64, error) {
	var r struct {
		Height *uint64 `json:"height"`
	}
	if err := w.call(ctx, "get_height", struct{}{}, &r); err != nil {
		return 0, err
	}
	if r.Height == nil {
		return 0, errors.New("wallet rpc: height missing")
	}
	return *r.Height, nil
}

type rpcSubaddr struct {
	Major uint32 `json:"major"`
	Minor uint32 `json:"minor"`
}

// Payments returns all unlocked payments with a payment ID above since (since itself
// does not count, that is how wallet2::get_payments filters).
func (w *Wallet) Payments(ctx context.Context, since uint64) ([]Payment, error) {
	var bulk struct {
		Payments []struct {
			PaymentID    string     `json:"payment_id"`
			TxHash       string     `json:"tx_hash"`
			Amount       uint64     `json:"amount"`
			BlockHeight  uint64     `json:"block_height"`
			UnlockTime   uint64     `json:"unlock_time"`
			SubaddrIndex rpcSubaddr `json:"subaddr_index"`
		} `json:"payments"`
	}
	req := map[string]any{"payment_ids": []string{}, "min_block_height": since}
	if err := w.call(ctx, "get_bulk_payments", req, &bulk); err != nil {
		return nil, err
	}

	type outs struct {
		keys   []string
		sum    uint64
		height uint64
		bad    bool
	}
	var ps []Payment
	var byTx map[string]*outs
	for _, p := range bulk.Payments {
		// Main address only (integrated addresses), no unlock time, 8-byte ID only.
		if p.UnlockTime != 0 || p.Amount == 0 || p.BlockHeight == 0 || p.SubaddrIndex != (rpcSubaddr{}) {
			continue
		}
		pid, ok := shortPaymentID(p.PaymentID)
		if !ok {
			continue
		}
		tx, ok := hex32(p.TxHash)
		if !ok {
			continue
		}
		ps = append(ps, Payment{PaymentID: pid, TxHash: tx, Amount: p.Amount, Height: p.BlockHeight})
		if byTx == nil {
			byTx = make(map[string]*outs, len(bulk.Payments))
		}
		byTx[tx] = nil
	}

	var in struct {
		Transfers []struct {
			Amount       uint64     `json:"amount"`
			TxHash       string     `json:"tx_hash"`
			Pubkey       string     `json:"pubkey"`
			BlockHeight  uint64     `json:"block_height"`
			SubaddrIndex rpcSubaddr `json:"subaddr_index"`
		} `json:"transfers"`
	}
	req = map[string]any{"transfer_type": "all", "account_index": 0, "subaddr_indices": []uint32{0}}
	if err := w.call(ctx, "incoming_transfers", req, &in); err != nil {
		return nil, err
	}
	if len(byTx) > 0 {
		for _, t := range in.Transfers {
			if t.SubaddrIndex != (rpcSubaddr{}) {
				continue
			}
			tx, ok := hex32(t.TxHash)
			if !ok {
				continue
			}
			o, needed := byTx[tx]
			if !needed {
				continue
			}
			if o == nil {
				o = &outs{height: t.BlockHeight}
				byTx[tx] = o
			}
			key, ok := hex32(t.Pubkey)
			s, carry := bits.Add64(o.sum, t.Amount, 0)
			if !ok || carry != 0 || t.BlockHeight != o.height {
				o.bad = true
			}
			o.keys = append(o.keys, key)
			o.sum = s
		}
		for i := range ps {
			p := &ps[i]
			if o := byTx[p.TxHash]; o != nil && !o.bad && o.sum == p.Amount && o.height == p.Height {
				if len(o.keys) == 1 {
					p.OutKey = o.keys[0]
				} else if len(o.keys) > 1 {
					sort.Strings(o.keys)
					p.OutKey = strings.Join(o.keys, ",")
				}
			}
		}
	}
	return ps, nil
}

// shortPaymentID accepts 16 hex characters or 64 with 48 trailing zeros; the zero ID is not valid.
func shortPaymentID(s string) (pid [8]byte, ok bool) {
	switch len(s) {
	case 16:
	case 64:
		if strings.Trim(s[16:], "0") != "" {
			return pid, false
		}
		s = s[:16]
	default:
		return pid, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 8 {
		return pid, false
	}
	pid = [8]byte(b)
	return pid, pid != [8]byte{}
}

// hex32 checks 32 bytes of hex and returns it lowercased, without a copy if it is already lowercase.
func hex32(s string) (string, bool) {
	if len(s) != 64 {
		return "", false
	}
	upper := false
	for i := range 64 {
		c := s[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			continue
		}
		if c >= 'A' && c <= 'F' {
			upper = true
			continue
		}
		return "", false
	}
	if !upper {
		return s, true
	}
	var b [64]byte
	for i := range 64 {
		c := s[i]
		if c >= 'A' && c <= 'F' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b[:]), true
}

func (w *Wallet) call(ctx context.Context, method string, params, out any) error {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "0", "method": method, "params": params})
	if err != nil {
		return err
	}
	client := w.HTTP
	if client == nil {
		client = walletHTTP
	}
	url := strings.TrimSuffix(w.URL, "/") + "/json_rpc"

	w.mu.Lock()
	defer w.mu.Unlock()
	fresh := false // challenge comes from this call
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if w.dg != nil {
			w.nc++
			auth, err := w.dg.authorize(w.User, w.Pass, req.Method, req.URL.RequestURI(), w.nc)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", auth)
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("wallet rpc %s: %w", method, err)
		}
		if resp.StatusCode == http.StatusUnauthorized {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			// First request, expired nonce or restarted wallet: new challenge, once.
			if fresh || w.User == "" {
				w.dg = nil
				return fmt.Errorf("wallet rpc %s: login rejected", method)
			}
			dg, err := parseDigest(resp.Header.Values("Www-Authenticate"))
			if err != nil {
				w.dg = nil
				return fmt.Errorf("wallet rpc %s: %w", method, err)
			}
			w.dg, w.nc, fresh = dg, 0, true
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return fmt.Errorf("wallet rpc %s: http %d", method, resp.StatusCode)
		}
		err = decodeRPC(resp.Body, method, out)
		resp.Body.Close()
		return err
	}
}

// decodeRPC reads a JSON-RPC response in one pass: at most walletMaxBody, exactly one object,
// a reported error takes precedence, a missing or empty result is an error.
func decodeRPC(r io.Reader, method string, out any) error {
	lr := &io.LimitedReader{R: r, N: walletMaxBody + 1}
	dec := json.NewDecoder(lr)
	wrap := func(err error) error {
		if lr.N == 0 {
			return fmt.Errorf("wallet rpc %s: response too large", method)
		}
		return fmt.Errorf("wallet rpc %s: %w", method, err)
	}
	expectEOF := func() error {
		if _, err := dec.Token(); err != io.EOF {
			if err == nil {
				err = errors.New("unexpected trailing JSON")
			}
			return wrap(err)
		}
		if lr.N == 0 {
			return fmt.Errorf("wallet rpc %s: response too large", method)
		}
		return nil
	}
	tok, err := dec.Token()
	if err != nil {
		return wrap(err)
	}
	if tok == nil {
		if err := expectEOF(); err != nil {
			return err
		}
		return fmt.Errorf("wallet rpc %s: result missing", method)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return wrap(fmt.Errorf("unexpected JSON token %v", tok))
	}
	var rpcErr *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	var haveResult bool
	var discard json.RawMessage
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return wrap(err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return wrap(fmt.Errorf("unexpected JSON key %v", keyTok))
		}
		switch key {
		case "result":
			if rpcErr != nil {
				if err := dec.Decode(&discard); err != nil {
					return wrap(err)
				}
				continue
			}
			res := out
			if err := dec.Decode(&res); err != nil {
				return wrap(err)
			}
			haveResult = res != nil
		case "error":
			rpcErr = nil
			if err := dec.Decode(&rpcErr); err != nil {
				return wrap(err)
			}
		default:
			if err := dec.Decode(&discard); err != nil {
				return wrap(err)
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return wrap(err)
	}
	if err := expectEOF(); err != nil {
		return err
	}
	if rpcErr != nil {
		return fmt.Errorf("wallet rpc %s: error %d: %s", method, rpcErr.Code, rpcErr.Message)
	}
	if !haveResult {
		return fmt.Errorf("wallet rpc %s: result missing", method)
	}
	return nil
}

// ---------- HTTP-Digest (RFC 7616, qop=auth) ----------

// parseDigest picks the best of the challenges: SHA-256 over MD5, no -sess.
func parseDigest(headers []string) (*digestChallenge, error) {
	var best *digestChallenge
	for _, h := range headers {
		scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
		if !strings.EqualFold(scheme, "Digest") {
			continue
		}
		f := digestFields(rest)
		qopOK := false
		for q := range strings.SplitSeq(f["qop"], ",") {
			if strings.EqualFold(strings.TrimSpace(q), "auth") {
				qopOK = true
			}
		}
		if !qopOK || f["nonce"] == "" {
			continue
		}
		c := &digestChallenge{realm: f["realm"], nonce: f["nonce"], opaque: f["opaque"]}
		switch strings.ToUpper(f["algorithm"]) {
		case "SHA-256":
			c.algo, c.h = "SHA-256", sha256.New
		case "MD5", "":
			c.algo, c.h = "MD5", md5.New
		default:
			continue
		}
		if best == nil || (best.algo == "MD5" && c.algo == "SHA-256") {
			best = c
		}
	}
	if best == nil {
		return nil, errors.New("no suitable digest challenge")
	}
	return best, nil
}

// digestFields splits k=v, k="v" (with \ escapes inside quotes).
func digestFields(s string) map[string]string {
	f := map[string]string{}
	for {
		s = strings.TrimLeft(s, " \t,")
		k, rest, ok := strings.Cut(s, "=")
		if !ok {
			return f
		}
		k = strings.ToLower(strings.TrimSpace(k))
		rest = strings.TrimLeft(rest, " \t")
		var v strings.Builder
		if strings.HasPrefix(rest, `"`) {
			i := 1
			for ; i < len(rest) && rest[i] != '"'; i++ {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
				}
				v.WriteByte(rest[i])
			}
			s = rest[min(i+1, len(rest)):]
		} else {
			end := strings.IndexByte(rest, ',')
			if end < 0 {
				end = len(rest)
			}
			v.WriteString(strings.TrimSpace(rest[:end]))
			s = rest[end:]
		}
		f[k] = v.String()
	}
}

func digestHex(h func() hash.Hash, parts ...string) string {
	d := h()
	io.WriteString(d, strings.Join(parts, ":"))
	return hex.EncodeToString(d.Sum(nil))
}

func digestQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func (c *digestChallenge) authorize(user, pass, method, uri string, nc uint32) (string, error) {
	var cn [16]byte
	if _, err := rand.Read(cn[:]); err != nil {
		return "", err
	}
	cnonce := hex.EncodeToString(cn[:])
	ncs := fmt.Sprintf("%08x", nc)
	ha1 := digestHex(c.h, user, c.realm, pass)
	ha2 := digestHex(c.h, method, uri)
	resp := digestHex(c.h, ha1, c.nonce, ncs, cnonce, "auth", ha2)
	s := "Digest username=" + digestQuote(user) +
		", realm=" + digestQuote(c.realm) +
		", nonce=" + digestQuote(c.nonce) +
		", uri=" + digestQuote(uri) +
		", algorithm=" + c.algo +
		", response=" + digestQuote(resp) +
		", qop=auth, nc=" + ncs +
		", cnonce=" + digestQuote(cnonce)
	if c.opaque != "" {
		s += ", opaque=" + digestQuote(c.opaque)
	}
	return s, nil
}

// ---------- Reconciliation ----------

// agreed returns the payments both wallets report identically (TxHash, amount, height, payment ID, and OutKey if both have it),
// with at least minConf confirmations measured against the lower of the two heights. Each output key counts once.
func agreed(a, b []Payment, heightA, heightB uint64, minConf uint64) []Payment {
	top := min(heightA, heightB)
	// Exactly one entry per transaction per wallet; duplicates are suspicious and are dropped.
	index := func(ps []Payment) map[string]Payment {
		m := map[string]Payment{}
		dup := map[string]bool{}
		for _, p := range ps {
			if _, ok := m[p.TxHash]; ok {
				dup[p.TxHash] = true
			}
			m[p.TxHash] = p
		}
		for tx := range dup {
			delete(m, tx)
		}
		return m
	}
	ma, mb := index(a), index(b)

	var cand []Payment
	for tx, p := range ma {
		q, ok := mb[tx]
		if !ok || p.Amount != q.Amount || p.Height != q.Height || p.PaymentID != q.PaymentID {
			continue
		}
		if p.OutKey != "" && q.OutKey != "" && p.OutKey != q.OutKey {
			continue
		}
		if p.OutKey == "" {
			p.OutKey = q.OutKey
		}
		if p.Height == 0 || p.Height >= top || top-p.Height < minConf {
			continue
		}
		cand = append(cand, p)
	}
	sort.Slice(cand, func(i, j int) bool {
		if cand[i].Height != cand[j].Height {
			return cand[i].Height < cand[j].Height
		}
		return cand[i].TxHash < cand[j].TxHash
	})

	// The earliest payment with a key counts, later ones with the same key do not.
	seen := map[string]bool{}
	var out []Payment
next:
	for _, p := range cand {
		var keys []string
		if p.OutKey != "" {
			keys = strings.Split(p.OutKey, ",")
		}
		for _, k := range keys {
			if seen[k] {
				continue next
			}
		}
		for _, k := range keys {
			seen[k] = true
		}
		out = append(out, p)
	}
	return out
}

// paidFor sums the confirmed payments for a payment ID.
func paidFor(ps []Payment, pid [8]byte) (sum uint64, firstHeight uint64) {
	for _, p := range ps {
		if p.PaymentID != pid {
			continue
		}
		s, carry := bits.Add64(sum, p.Amount, 0)
		if carry != 0 {
			s = math.MaxUint64
		}
		sum = s
		if firstHeight == 0 || p.Height < firstHeight {
			firstHeight = p.Height
		}
	}
	return sum, firstHeight
}
