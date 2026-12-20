// Package dkim verifies DKIM signatures of confirmation and stop mails.
package dkim

// DKIM verification for confirmation and stop mails (RFC 6376, Ed25519 per RFC 8463).
// An address counts as proven when its domain freshly signed exactly this mail.
// Everything is strict: when in doubt, reject; the sender can simply send again.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"
)

// TXTLookup returns the TXT records of a name (in production: our own resolver on 127.0.0.1:53).
type TXTLookup func(ctx context.Context, name string) ([]string, error)

const (
	dkimMaxSigs   = 5
	dkimMaxAge    = time.Hour
	dkimMaxFuture = 5 * time.Minute
	dkimMinRSA    = 1024
	dkimMaxRSA    = 8192 // larger keys only cost CPU time
	dkimMaxMsg    = 1 << 20
	dkimMaxFields = 1000
	dkimMaxFolds  = 200
	dkimMaxH      = 100 // entries in h=
	dkimMaxKeys   = 10  // TXT records per selector
	dkimFWS       = " \t\r\n"
)

var (
	dkimCRLF        = []byte("\r\n")
	errDKIMRevoked  = errors.New("key revoked (empty p=)")
	errDKIMTestMode = errors.New("key in test mode (t=y)")
	// ErrTemp: the key could not be fetched right now (DNS timeout, SERVFAIL). Try again later.
	ErrTemp = errors.New("dns temporarily unreachable")
)

// dkimField is a header field. DKIM needs raw for canonicalization, everything else uses value.
type dkimField struct {
	name  string // lowercase
	raw   string // as received, with folding and trailing CRLF
	value string // unfolded, without surrounding whitespace
}

type dkimMsg struct {
	fields []dkimField
	body   []byte // with CRLF
}

// dkimSig is a parsed DKIM-Signature header field.
type dkimSig struct {
	rsa         bool // otherwise ed25519
	hdrRelaxed  bool
	bodyRelaxed bool
	d, s        string
	iDom        string // domain from i=, otherwise d
	headers     []string
	bh, b       []byte
	t, x        int64
	hasT, hasX  bool
}

// CheckSignedMail verifies an incoming mail. msg has LF line endings (that is how readData in smtpd.go
// delivers it; bare CR/LF were already rejected there, so turn every LF into CRLF for canonicalization).
// toAddr is the address that must appear in the To header (e.g. "v-abc…@mailcover.de"), subject the exact
// expected subject (compared case-insensitively, after trimming surrounding whitespace).
// Result: the From address in normal form (lowercase, ASCII), or an error.
func CheckSignedMail(ctx context.Context, msg []byte, toAddr, subject string, now time.Time, txt TXTLookup) (string, error) {
	m, err := dkimParse(msg)
	if err != nil {
		return "", err
	}
	one := map[string]*dkimField{}
	count := map[string]int{}
	var sigs []int
	for i := range m.fields {
		f := &m.fields[i]
		switch f.name {
		case "from", "to", "subject", "date":
			count[f.name]++
			one[f.name] = f
		case "auto-submitted":
			if !strings.EqualFold(f.value, "no") {
				return "", errors.New("auto-generated mail")
			}
		case "precedence":
			switch strings.ToLower(f.value) {
			case "bulk", "junk", "list":
				return "", errors.New("bulk or list mail")
			}
		case "list-id", "in-reply-to", "references":
			return "", fmt.Errorf("header %s not allowed", f.name)
		case "dkim-signature":
			sigs = append(sigs, i)
		}
	}
	for _, n := range []string{"from", "to", "subject", "date"} {
		if count[n] != 1 {
			return "", fmt.Errorf("header %s must occur exactly once", n)
		}
	}
	// No RFC 2047 decoding and ASCII only, so Unicode case folding cannot make things equal
	if s := one["subject"].value; !dkimASCII(s) || !strings.EqualFold(s, strings.TrimSpace(subject)) {
		return "", errors.New("wrong subject")
	}
	want, ok := NormAddr(toAddr)
	if !ok {
		return "", errors.New("invalid target address")
	}
	list, err := mail.ParseAddressList(one["to"].value)
	if err != nil {
		return "", errors.New("invalid to header")
	}
	if !slices.ContainsFunc(list, func(a *mail.Address) bool {
		n, ok := NormAddr(a.Address)
		return ok && n == want
	}) {
		return "", errors.New("to does not contain the expected address")
	}
	from, err := dkimFrom(one["from"].value)
	if err != nil {
		return "", err
	}
	fromDom := from[strings.IndexByte(from, '@')+1:]
	switch {
	case len(sigs) == 0:
		return "", errors.New("no dkim signature")
	case len(sigs) > dkimMaxSigs:
		return "", errors.New("too many dkim signatures")
	}
	var last, temp error
	for _, i := range sigs {
		if last = dkimAccept(ctx, m, i, fromDom, one["date"].value, now, txt); last == nil {
			return from, nil
		}
		if errors.Is(last, ErrTemp) {
			temp = last
		}
	}
	if temp != nil {
		return "", temp // a signature could not be checked only because DNS was unavailable
	}
	return "", fmt.Errorf("no valid dkim signature: %w", last)
}

// NormAddr brings an address into its single canonical spelling: lowercase, ASCII only, exactly one @, no
// quotes, no spaces, local part and domain not empty, at most 254 characters.
func NormAddr(s string) (string, bool) {
	if s == "" || len(s) > 254 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		// control characters, whitespace and RFC 5322 specials except . and @
		if c := s[i]; c <= ' ' || c >= 0x7f || strings.IndexByte(`"(),:;<>[\]`, c) >= 0 {
			return "", false
		}
	}
	s = strings.ToLower(s)
	at := strings.IndexByte(s, '@')
	if at < 1 || at == len(s)-1 || strings.Count(s, "@") != 1 {
		return "", false
	}
	if d := s[at+1:]; d[0] == '.' || d[len(d)-1] == '.' || strings.Contains(d, "..") {
		return "", false
	}
	return s, true
}

// dkimAccept checks a signature against our rules and only then cryptographically,
// so that unsuitable signatures do not trigger a DNS query.
func dkimAccept(ctx context.Context, m *dkimMsg, idx int, fromDom, date string, now time.Time, txt TXTLookup) error {
	sig, err := dkimParseSig(m.fields[idx].value)
	if err != nil {
		return err
	}
	if fromDom != sig.d && !strings.HasSuffix(fromDom, "."+sig.d) {
		return errors.New("d= does not match the sender domain")
	}
	if !slices.Contains(sig.headers, "subject") {
		return errors.New("subject not signed")
	}
	if sig.hasX {
		if now.Unix() > sig.x {
			return errors.New("signature expired (x=)")
		}
		if sig.hasT && sig.x <= sig.t {
			return errors.New("x= not after t=")
		}
	}
	var ts time.Time
	if sig.hasT {
		ts = time.Unix(sig.t, 0)
	} else {
		if !slices.Contains(sig.headers, "date") {
			return errors.New("without t= date must be signed")
		}
		if ts, err = mail.ParseDate(date); err != nil {
			return errors.New("invalid date")
		}
	}
	if ts.Before(now.Add(-dkimMaxAge)) {
		return errors.New("signature too old")
	}
	if ts.After(now.Add(dkimMaxFuture)) {
		return errors.New("signature from the future")
	}
	return dkimCheck(ctx, m, idx, sig, txt)
}

// dkimFrom reads the From address strictly: exactly one address, no group, ASCII only,
// no quoted local part. The raw text must match what net/mail understands.
func dkimFrom(v string) (string, error) {
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < ' ' && c != '\t') || c >= 0x7f {
			return "", errors.New("from not ascii")
		}
	}
	a, err := mail.ParseAddress(v)
	if err != nil {
		return "", errors.New("invalid from header")
	}
	spec, err := dkimAddrSpec(v)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(spec, a.Address) {
		return "", errors.New("from address ambiguous")
	}
	addr, ok := NormAddr(a.Address)
	if !ok {
		return "", errors.New("invalid from address")
	}
	return addr, nil
}

// dkimAddrSpec extracts the address from the raw From value: comments are dropped, quoted parts
// become a single " (a quoted local part then no longer matches the address).
func dkimAddrSpec(v string) (string, error) {
	var out []byte
	depth, quote := 0, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case quote:
			if c == '\\' {
				i++
			} else if c == '"' {
				quote = false
			}
		case depth > 0:
			switch c {
			case '\\':
				i++
			case '(':
				depth++
			case ')':
				depth--
			}
		case c == '"':
			quote = true
			out = append(out, '"')
		case c == '(':
			depth = 1
		case c == ')':
			return "", errors.New("invalid from header")
		default:
			out = append(out, c)
		}
	}
	s := string(out)
	if quote || depth > 0 || strings.ContainsAny(s, ":;,") {
		return "", errors.New("group or multiple addresses in from")
	}
	l, r := strings.IndexByte(s, '<'), strings.IndexByte(s, '>')
	if l >= 0 || r >= 0 {
		if l < 0 || r < l || strings.Count(s, "<") != 1 || strings.Count(s, ">") != 1 || strings.TrimSpace(s[r+1:]) != "" {
			return "", errors.New("invalid from header")
		}
		s = s[l+1 : r]
	}
	return strings.TrimSpace(s), nil
}

// dkimParse splits the mail into header fields and body, with CRLF instead of LF.
func dkimParse(msg []byte) (*dkimMsg, error) {
	if len(msg) > dkimMaxMsg {
		return nil, errors.New("mail too large")
	}
	m := bytes.ReplaceAll(msg, dkimCRLF, []byte("\n"))
	if bytes.IndexByte(m, '\r') >= 0 {
		return nil, errors.New("bare cr in mail")
	}
	m = bytes.ReplaceAll(m, []byte("\n"), dkimCRLF)
	if len(m) == 0 || bytes.HasPrefix(m, dkimCRLF) {
		return nil, errors.New("no header fields")
	}
	hdr, body := m, []byte(nil)
	if i := bytes.Index(m, []byte("\r\n\r\n")); i >= 0 {
		hdr, body = m[:i+2], m[i+4:]
	} else if !bytes.HasSuffix(hdr, dkimCRLF) {
		hdr = append(hdr, dkimCRLF...)
	}
	// Folded lines are collected as pieces and joined once at the end (linear, not
	// quadratic); at most dkimMaxFolds per header field.
	var fields []dkimField
	var parts [][]string
	for len(hdr) > 0 {
		i := bytes.Index(hdr, dkimCRLF)
		line := string(hdr[:i+2])
		hdr = hdr[i+2:]
		if line[0] == ' ' || line[0] == '\t' {
			if len(fields) == 0 {
				return nil, errors.New("folding without header field")
			}
			if len(parts[len(parts)-1]) >= dkimMaxFolds {
				return nil, errors.New("too many folds")
			}
			parts[len(parts)-1] = append(parts[len(parts)-1], line)
			continue
		}
		name, _, ok := strings.Cut(line, ":")
		name = strings.TrimRight(name, " \t")
		if !ok || !dkimToken(name) {
			return nil, errors.New("invalid header field")
		}
		if len(fields) >= dkimMaxFields {
			return nil, errors.New("too many header fields")
		}
		fields = append(fields, dkimField{name: strings.ToLower(name)})
		parts = append(parts, []string{line})
	}
	for i := range fields {
		fields[i].raw = strings.Join(parts[i], "")
	}
	for i := range fields {
		_, v, _ := strings.Cut(fields[i].raw, ":")
		fields[i].value = strings.Trim(strings.ReplaceAll(v, "\r\n", ""), " \t")
	}
	return &dkimMsg{fields: fields, body: body}, nil
}

// dkimParseSig reads the tags of a DKIM-Signature and checks everything that works without DNS.
func dkimParseSig(v string) (*dkimSig, error) {
	tg, err := dkimTags(v)
	if err != nil {
		return nil, err
	}
	for _, k := range []string{"v", "a", "b", "bh", "d", "h", "s"} {
		if _, ok := tg[k]; !ok {
			return nil, fmt.Errorf("tag %s= missing", k)
		}
	}
	if tg["v"] != "1" {
		return nil, errors.New("v= not 1")
	}
	if _, ok := tg["l"]; ok {
		return nil, errors.New("l= not allowed")
	}
	sig := &dkimSig{}
	switch strings.ToLower(tg["a"]) {
	case "rsa-sha256":
		sig.rsa = true
	case "ed25519-sha256":
	default:
		return nil, errors.New("algorithm not allowed")
	}
	if c, ok := tg["c"]; ok {
		hc, bc, slash := strings.Cut(strings.ToLower(c), "/")
		if !slash {
			bc = "simple"
		}
		var ok1, ok2 bool
		sig.hdrRelaxed, ok1 = dkimCanonName(hc)
		sig.bodyRelaxed, ok2 = dkimCanonName(bc)
		if !ok1 || !ok2 {
			return nil, errors.New("invalid c=")
		}
	}
	sig.d, sig.s = strings.ToLower(tg["d"]), strings.ToLower(tg["s"])
	if !dkimDomain(sig.d, 2) || !dkimDomain(sig.s, 1) {
		return nil, errors.New("invalid d= or s=")
	}
	for _, n := range strings.Split(tg["h"], ":") {
		n = strings.ToLower(strings.Trim(n, dkimFWS))
		if !dkimToken(n) || len(sig.headers) >= dkimMaxH {
			return nil, errors.New("invalid h=")
		}
		sig.headers = append(sig.headers, n)
	}
	if !slices.Contains(sig.headers, "from") {
		return nil, errors.New("from not signed")
	}
	sig.iDom = sig.d
	if i, ok := tg["i"]; ok {
		at := strings.LastIndexByte(i, '@')
		if at < 0 {
			return nil, errors.New("invalid i=")
		}
		sig.iDom = strings.ToLower(i[at+1:])
		if sig.iDom != sig.d && !strings.HasSuffix(sig.iDom, "."+sig.d) {
			return nil, errors.New("i= not in d=")
		}
	}
	if q, ok := tg["q"]; ok && !dkimListHas(q, "dns/txt") {
		return nil, errors.New("q= without dns/txt")
	}
	if t, ok := tg["t"]; ok {
		if sig.t, ok = dkimTime(t); !ok {
			return nil, errors.New("invalid t=")
		}
		sig.hasT = true
	}
	if x, ok := tg["x"]; ok {
		if sig.x, ok = dkimTime(x); !ok {
			return nil, errors.New("invalid x=")
		}
		sig.hasX = true
	}
	if sig.bh, err = base64.StdEncoding.DecodeString(dkimNoWS(tg["bh"])); err != nil || len(sig.bh) != sha256.Size {
		return nil, errors.New("invalid bh=")
	}
	if sig.b, err = base64.StdEncoding.DecodeString(dkimNoWS(tg["b"])); err != nil || len(sig.b) == 0 || len(sig.b) > dkimMaxRSA/8 {
		return nil, errors.New("invalid b=")
	}
	return sig, nil
}

// dkimCheck verifies the body hash and the signature with the key from DNS.
func dkimCheck(ctx context.Context, m *dkimMsg, idx int, sig *dkimSig, txt TXTLookup) error {
	bh := sha256.Sum256(dkimBody(m.body, sig.bodyRelaxed))
	if subtle.ConstantTimeCompare(bh[:], sig.bh) != 1 {
		return errors.New("body hash mismatch")
	}
	keys, err := dkimKeys(ctx, sig, txt)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(dkimHeaderData(m, idx, sig.headers, sig.hdrRelaxed))
	for _, k := range keys {
		switch k := k.(type) {
		case *rsa.PublicKey:
			if rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig.b) == nil {
				return nil
			}
		case ed25519.PublicKey:
			// RFC 8463: Ed25519 signs the SHA-256 hash, not the data itself
			if ed25519.Verify(k, sum[:], sig.b) {
				return nil
			}
		}
	}
	return errors.New("signature invalid")
}

// dkimHeaderData builds the header fields to hash: each one from h= from bottom to top, missing ones
// count as empty, last the signature itself with empty b= and without trailing CRLF.
func dkimHeaderData(m *dkimMsg, idx int, names []string, relaxed bool) []byte {
	used := make([]bool, len(m.fields))
	used[idx] = true // the signature itself did not exist yet at signing time
	var buf []byte
	for _, n := range names {
		for j := len(m.fields) - 1; j >= 0; j-- {
			if !used[j] && m.fields[j].name == n {
				used[j] = true
				buf = append(buf, dkimCanonHeader(m.fields[j].raw, relaxed)...)
				break
			}
		}
	}
	raw := dkimStripB(strings.TrimSuffix(m.fields[idx].raw, "\r\n"))
	return append(buf, strings.TrimSuffix(dkimCanonHeader(raw, relaxed), "\r\n")...)
}

// dkimStripB empties the value of b= in the raw text, "b=" itself stays.
func dkimStripB(raw string) string {
	colon := strings.IndexByte(raw, ':')
	var out strings.Builder
	out.WriteString(raw[:colon+1])
	rest := raw[colon+1:]
	for first := true; ; first = false {
		seg, after, more := strings.Cut(rest, ";")
		if !first {
			out.WriteByte(';')
		}
		if name, _, ok := strings.Cut(seg, "="); ok && strings.Trim(name, dkimFWS) == "b" {
			out.WriteString(seg[:len(name)+1])
		} else {
			out.WriteString(seg)
		}
		if !more {
			return out.String()
		}
		rest = after
	}
}

func dkimCanonHeader(raw string, relaxed bool) string {
	if !relaxed {
		return raw
	}
	name, v, _ := strings.Cut(raw, ":")
	v = strings.ReplaceAll(v, "\r\n", "")
	return strings.ToLower(strings.TrimRight(name, " \t")) + ":" + string(dkimSqueeze([]byte(v), false)) + "\r\n"
}

// dkimBody canonicalizes the body. simple: drop trailing empty lines, exactly one CRLF at the end,
// empty body becomes CRLF. relaxed: additionally collapse whitespace, empty body stays empty.
func dkimBody(body []byte, relaxed bool) []byte {
	b := body
	for bytes.HasSuffix(b, dkimCRLF) {
		b = b[:len(b)-2]
	}
	if !relaxed {
		return append(bytes.Clone(b), dkimCRLF...)
	}
	if len(b) == 0 {
		return nil
	}
	out := make([]byte, 0, len(b)+2)
	for _, line := range bytes.Split(b, dkimCRLF) {
		out = append(out, dkimSqueeze(line, true)...)
		out = append(out, dkimCRLF...)
	}
	// whitespace-only lines are now empty and are dropped at the end too
	for bytes.HasSuffix(out, []byte("\r\n\r\n")) {
		out = out[:len(out)-2]
	}
	if bytes.Equal(out, dkimCRLF) {
		return nil
	}
	return out
}

// dkimSqueeze turns every run of SP/HTAB into one SP and removes trailing whitespace,
// leading whitespace only if keepLead is not set.
func dkimSqueeze(b []byte, keepLead bool) []byte {
	out := make([]byte, 0, len(b))
	sp := false
	for _, c := range b {
		if c == ' ' || c == '\t' {
			sp = true
			continue
		}
		if sp && (keepLead || len(out) > 0) {
			out = append(out, ' ')
		}
		sp = false
		out = append(out, c)
	}
	return out
}

// dkimKeys fetches the keys for the selector. A revoked or test key makes the signature
// fail immediately, even if a usable record sits next to it.
func dkimKeys(ctx context.Context, sig *dkimSig, txt TXTLookup) ([]crypto.PublicKey, error) {
	recs, err := txt(ctx, sig.s+"._domainkey."+sig.d)
	if err != nil {
		if de := (*net.DNSError)(nil); !errors.As(err, &de) || !de.IsNotFound {
			return nil, fmt.Errorf("%w: %w", ErrTemp, err)
		}
		return nil, fmt.Errorf("dns: %w", err)
	}
	var keys []crypto.PublicKey
	last := errors.New("no key in dns")
	for i, r := range recs {
		if i >= dkimMaxKeys {
			break
		}
		k, err := dkimParseKey(r, sig)
		switch {
		case errors.Is(err, errDKIMRevoked), errors.Is(err, errDKIMTestMode):
			return nil, err
		case err != nil:
			last = err
		default:
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, last
	}
	return keys, nil
}

// dkimParseKey reads a key record (RFC 6376 3.6.1).
func dkimParseKey(rec string, sig *dkimSig) (crypto.PublicKey, error) {
	tg, err := dkimTags(rec)
	if err != nil {
		return nil, err
	}
	if v, ok := tg["v"]; ok && v != "DKIM1" {
		return nil, errors.New("key: v= not DKIM1")
	}
	p, ok := tg["p"]
	if !ok {
		return nil, errors.New("key: p= missing")
	}
	if p = dkimNoWS(p); p == "" {
		return nil, errDKIMRevoked
	}
	if t, ok := tg["t"]; ok {
		if dkimListHas(t, "y") {
			return nil, errDKIMTestMode
		}
		if dkimListHas(t, "s") && sig.iDom != sig.d {
			return nil, errors.New("key: t=s requires i= equal to d=")
		}
	}
	k := "rsa"
	if v, ok := tg["k"]; ok {
		k = strings.ToLower(v)
	}
	if (k == "rsa") != sig.rsa || (k != "rsa" && k != "ed25519") {
		return nil, errors.New("key: k= does not match a=")
	}
	if h, ok := tg["h"]; ok && !dkimListHas(h, "sha256") {
		return nil, errors.New("key: h= without sha256")
	}
	if s, ok := tg["s"]; ok && !dkimListHas(s, "email") && !dkimListHas(s, "*") {
		return nil, errors.New("key: s= without email")
	}
	der, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return nil, errors.New("key: invalid p=")
	}
	if !sig.rsa {
		if len(der) != ed25519.PublicKeySize {
			return nil, errors.New("key: ed25519 not 32 bytes")
		}
		return ed25519.PublicKey(der), nil
	}
	var pub *rsa.PublicKey
	if pk, err := x509.ParsePKIXPublicKey(der); err == nil {
		pub, _ = pk.(*rsa.PublicKey)
	} else if pk, err := x509.ParsePKCS1PublicKey(der); err == nil {
		pub = pk // some providers publish PKCS#1 instead of SubjectPublicKeyInfo
	}
	if pub == nil {
		return nil, errors.New("key: not an rsa key")
	}
	if n := pub.N.BitLen(); n < dkimMinRSA || n > dkimMaxRSA {
		return nil, fmt.Errorf("key: rsa with %d bits not allowed", n)
	}
	return pub, nil
}

// dkimTags reads a tag list (RFC 6376 3.2). Duplicate tags make it invalid.
func dkimTags(s string) (map[string]string, error) {
	parts := strings.Split(s, ";")
	if len(parts) > 64 {
		return nil, errors.New("too many tags")
	}
	tags := make(map[string]string, len(parts))
	for i, p := range parts {
		if strings.Trim(p, dkimFWS) == "" {
			if i == len(parts)-1 {
				continue // a trailing ; is allowed
			}
			return nil, errors.New("empty tag")
		}
		name, val, ok := strings.Cut(p, "=")
		name = strings.Trim(name, dkimFWS)
		if !ok || !dkimTagName(name) {
			return nil, errors.New("invalid tag")
		}
		if _, dup := tags[name]; dup {
			return nil, fmt.Errorf("tag %s= duplicated", name)
		}
		tags[name] = strings.Trim(val, dkimFWS)
	}
	return tags, nil
}

func dkimTagName(s string) bool {
	if s == "" || !(s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z') {
		return false
	}
	for i := 1; i < len(s); i++ {
		if c := s[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// dkimToken checks a header field name: visible ASCII without a colon.
func dkimToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c >= 0x7f || c == ':' {
			return false
		}
	}
	return true
}

// dkimDomain checks d= and s=: labels made of a-z, 0-9, - and _, at least minLabels of them.
func dkimDomain(s string, minLabels int) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < minLabels {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return false
		}
		for i := 0; i < len(l); i++ {
			if c := l[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func dkimCanonName(s string) (relaxed, ok bool) {
	switch s {
	case "simple":
		return false, true
	case "relaxed":
		return true, true
	}
	return false, false
}

func dkimTime(s string) (int64, bool) {
	if s == "" || len(s) > 12 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// dkimListHas looks for v in a colon-separated list.
func dkimListHas(list, v string) bool {
	for _, e := range strings.Split(list, ":") {
		if strings.EqualFold(strings.Trim(e, dkimFWS), v) {
			return true
		}
	}
	return false
}

func dkimNoWS(s string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(dkimFWS, r) {
			return -1
		}
		return r
	}, s)
}

func dkimASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
