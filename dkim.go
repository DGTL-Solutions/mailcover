package main

// DKIM-Prüfung für Bestätigungs- und Stopp-Mails (RFC 6376, Ed25519 nach RFC 8463).
// Eine Adresse gilt als bewiesen, wenn ihre Domain genau diese Mail frisch signiert hat.
// Alles ist streng: Im Zweifel abweisen, der Absender kann einfach neu senden.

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

// TXTLookup liefert die TXT-Einträge eines Namens (in Produktion: eigener Resolver auf 127.0.0.1:53).
type TXTLookup func(ctx context.Context, name string) ([]string, error)

const (
	dkimMaxSigs   = 5
	dkimMaxAge    = time.Hour
	dkimMaxFuture = 5 * time.Minute
	dkimMinRSA    = 1024
	dkimMaxRSA    = 8192 // größere Schlüssel kosten nur Rechenzeit
	dkimMaxMsg    = 1 << 20
	dkimMaxFields = 1000
	dkimMaxFolds  = 200
	dkimMaxH      = 100 // Einträge in h=
	dkimMaxKeys   = 10  // TXT-Einträge pro Selektor
	dkimFWS       = " \t\r\n"
)

var (
	dkimCRLF        = []byte("\r\n")
	errDKIMRevoked  = errors.New("schlüssel widerrufen (p= leer)")
	errDKIMTestMode = errors.New("schlüssel im testmodus (t=y)")
	// errDKIMTemp: der Schlüssel war gerade nicht abrufbar (DNS-Zeitüberschreitung, SERVFAIL). Später nochmal.
	errDKIMTemp = errors.New("dns vorübergehend nicht erreichbar")
)

// dkimField ist eine Kopfzeile. raw braucht DKIM für die Kanonisierung, value alles andere.
type dkimField struct {
	name  string // klein
	raw   string // wie empfangen, mit Faltung und CRLF am Ende
	value string // entfaltet, ohne umgebenden Leerraum
}

type dkimMsg struct {
	fields []dkimField
	body   []byte // mit CRLF
}

// dkimSig ist eine geparste DKIM-Signature-Kopfzeile.
type dkimSig struct {
	rsa         bool // sonst ed25519
	hdrRelaxed  bool
	bodyRelaxed bool
	d, s        string
	iDom        string // Domain aus i=, sonst d
	headers     []string
	bh, b       []byte
	t, x        int64
	hasT, hasX  bool
}

// checkSignedMail prüft eine eingegangene Mail. msg hat LF-Zeilenenden (so liefert sie readData in smtpd.go;
// nackte CR/LF wurden dort schon abgewiesen, also für die Kanonisierung jedes LF zu CRLF machen).
// toAddr ist die Adresse, die im To-Header stehen muss (z. B. "v-abc…@mailcover.de"), subject der exakt
// erwartete Betreff (Vergleich ohne Beachtung von Groß/Klein, nach Entfernen von umgebendem Leerraum).
// Ergebnis: die From-Adresse in der Normalform (klein, ASCII), oder ein Fehler.
func checkSignedMail(ctx context.Context, msg []byte, toAddr, subject string, now time.Time, txt TXTLookup) (string, error) {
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
				return "", errors.New("automatisch erzeugte mail")
			}
		case "precedence":
			switch strings.ToLower(f.value) {
			case "bulk", "junk", "list":
				return "", errors.New("massen- oder listenmail")
			}
		case "list-id", "in-reply-to", "references":
			return "", fmt.Errorf("kopfzeile %s nicht erlaubt", f.name)
		case "dkim-signature":
			sigs = append(sigs, i)
		}
	}
	for _, n := range []string{"from", "to", "subject", "date"} {
		if count[n] != 1 {
			return "", fmt.Errorf("kopfzeile %s muss genau einmal vorkommen", n)
		}
	}
	// Kein RFC-2047-Dekodieren und nur ASCII, damit Unicode-Faltung nichts gleich macht
	if s := one["subject"].value; !dkimASCII(s) || !strings.EqualFold(s, strings.TrimSpace(subject)) {
		return "", errors.New("falscher betreff")
	}
	want, ok := normAddr(toAddr)
	if !ok {
		return "", errors.New("ungültige zieladresse")
	}
	list, err := mail.ParseAddressList(one["to"].value)
	if err != nil {
		return "", errors.New("ungültige to-kopfzeile")
	}
	if !slices.ContainsFunc(list, func(a *mail.Address) bool {
		n, ok := normAddr(a.Address)
		return ok && n == want
	}) {
		return "", errors.New("to enthält die erwartete adresse nicht")
	}
	from, err := dkimFrom(one["from"].value)
	if err != nil {
		return "", err
	}
	fromDom := from[strings.IndexByte(from, '@')+1:]
	switch {
	case len(sigs) == 0:
		return "", errors.New("keine dkim-signatur")
	case len(sigs) > dkimMaxSigs:
		return "", errors.New("zu viele dkim-signaturen")
	}
	var last, temp error
	for _, i := range sigs {
		if last = dkimAccept(ctx, m, i, fromDom, one["date"].value, now, txt); last == nil {
			return from, nil
		}
		if errors.Is(last, errDKIMTemp) {
			temp = last
		}
	}
	if temp != nil {
		return "", temp // eine Signatur konnte nur mangels DNS nicht geprüft werden
	}
	return "", fmt.Errorf("keine gültige dkim-signatur: %w", last)
}

// normAddr bringt eine Adresse in die eine Schreibweise: klein, nur ASCII, genau ein @, keine
// Anführungszeichen, keine Leerzeichen, lokaler Teil und Domain nicht leer, höchstens 254 Zeichen.
func normAddr(s string) (string, bool) {
	if s == "" || len(s) > 254 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		// Steuerzeichen, Leerraum und Sonderzeichen aus RFC 5322 außer . und @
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

// dkimAccept prüft eine Signatur gegen unsere Regeln und erst dann kryptografisch,
// damit unpassende Signaturen keine DNS-Abfrage auslösen.
func dkimAccept(ctx context.Context, m *dkimMsg, idx int, fromDom, date string, now time.Time, txt TXTLookup) error {
	sig, err := dkimParseSig(m.fields[idx].value)
	if err != nil {
		return err
	}
	if fromDom != sig.d && !strings.HasSuffix(fromDom, "."+sig.d) {
		return errors.New("d= passt nicht zur absender-domain")
	}
	if !slices.Contains(sig.headers, "subject") {
		return errors.New("subject nicht signiert")
	}
	if sig.hasX {
		if now.Unix() > sig.x {
			return errors.New("signatur abgelaufen (x=)")
		}
		if sig.hasT && sig.x <= sig.t {
			return errors.New("x= nicht nach t=")
		}
	}
	var ts time.Time
	if sig.hasT {
		ts = time.Unix(sig.t, 0)
	} else {
		if !slices.Contains(sig.headers, "date") {
			return errors.New("ohne t= muss date signiert sein")
		}
		if ts, err = mail.ParseDate(date); err != nil {
			return errors.New("ungültiges datum")
		}
	}
	if ts.Before(now.Add(-dkimMaxAge)) {
		return errors.New("signatur zu alt")
	}
	if ts.After(now.Add(dkimMaxFuture)) {
		return errors.New("signatur aus der zukunft")
	}
	return dkimCheck(ctx, m, idx, sig, txt)
}

// dkimFrom liest die From-Adresse streng: genau eine Adresse, keine Gruppe, nur ASCII,
// kein gequoteter lokaler Teil. Der rohe Text muss zu dem passen, was net/mail versteht.
func dkimFrom(v string) (string, error) {
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < ' ' && c != '\t') || c >= 0x7f {
			return "", errors.New("from nicht ascii")
		}
	}
	a, err := mail.ParseAddress(v)
	if err != nil {
		return "", errors.New("ungültige from-kopfzeile")
	}
	spec, err := dkimAddrSpec(v)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(spec, a.Address) {
		return "", errors.New("from-adresse nicht eindeutig")
	}
	addr, ok := normAddr(a.Address)
	if !ok {
		return "", errors.New("ungültige from-adresse")
	}
	return addr, nil
}

// dkimAddrSpec holt die Adresse aus dem rohen From-Wert: Kommentare fallen weg, gequotete Teile
// werden zu einem " (ein gequoteter lokaler Teil passt dann nicht mehr zur Adresse).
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
			return "", errors.New("ungültige from-kopfzeile")
		default:
			out = append(out, c)
		}
	}
	s := string(out)
	if quote || depth > 0 || strings.ContainsAny(s, ":;,") {
		return "", errors.New("gruppe oder mehrere adressen in from")
	}
	l, r := strings.IndexByte(s, '<'), strings.IndexByte(s, '>')
	if l >= 0 || r >= 0 {
		if l < 0 || r < l || strings.Count(s, "<") != 1 || strings.Count(s, ">") != 1 || strings.TrimSpace(s[r+1:]) != "" {
			return "", errors.New("ungültige from-kopfzeile")
		}
		s = s[l+1 : r]
	}
	return strings.TrimSpace(s), nil
}

// dkimParse zerlegt die Mail in Kopfzeilen und Body, mit CRLF statt LF.
func dkimParse(msg []byte) (*dkimMsg, error) {
	if len(msg) > dkimMaxMsg {
		return nil, errors.New("mail zu groß")
	}
	m := bytes.ReplaceAll(msg, dkimCRLF, []byte("\n"))
	if bytes.IndexByte(m, '\r') >= 0 {
		return nil, errors.New("nacktes cr in der mail")
	}
	m = bytes.ReplaceAll(m, []byte("\n"), dkimCRLF)
	if len(m) == 0 || bytes.HasPrefix(m, dkimCRLF) {
		return nil, errors.New("keine kopfzeilen")
	}
	hdr, body := m, []byte(nil)
	if i := bytes.Index(m, []byte("\r\n\r\n")); i >= 0 {
		hdr, body = m[:i+2], m[i+4:]
	} else if !bytes.HasSuffix(hdr, dkimCRLF) {
		hdr = append(hdr, dkimCRLF...)
	}
	// Faltungszeilen werden als Teilstücke gesammelt und am Ende einmal zusammengesetzt (linear, nicht
	// quadratisch); höchstens dkimMaxFolds je Kopfzeile.
	var fields []dkimField
	var parts [][]string
	for len(hdr) > 0 {
		i := bytes.Index(hdr, dkimCRLF)
		line := string(hdr[:i+2])
		hdr = hdr[i+2:]
		if line[0] == ' ' || line[0] == '\t' {
			if len(fields) == 0 {
				return nil, errors.New("faltung ohne kopfzeile")
			}
			if len(parts[len(parts)-1]) >= dkimMaxFolds {
				return nil, errors.New("zu viele faltungen")
			}
			parts[len(parts)-1] = append(parts[len(parts)-1], line)
			continue
		}
		name, _, ok := strings.Cut(line, ":")
		name = strings.TrimRight(name, " \t")
		if !ok || !dkimToken(name) {
			return nil, errors.New("ungültige kopfzeile")
		}
		if len(fields) >= dkimMaxFields {
			return nil, errors.New("zu viele kopfzeilen")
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

// dkimParseSig liest die Tags einer DKIM-Signature und prüft alles, was ohne DNS geht.
func dkimParseSig(v string) (*dkimSig, error) {
	tg, err := dkimTags(v)
	if err != nil {
		return nil, err
	}
	for _, k := range []string{"v", "a", "b", "bh", "d", "h", "s"} {
		if _, ok := tg[k]; !ok {
			return nil, fmt.Errorf("tag %s= fehlt", k)
		}
	}
	if tg["v"] != "1" {
		return nil, errors.New("v= nicht 1")
	}
	if _, ok := tg["l"]; ok {
		return nil, errors.New("l= nicht erlaubt")
	}
	sig := &dkimSig{}
	switch strings.ToLower(tg["a"]) {
	case "rsa-sha256":
		sig.rsa = true
	case "ed25519-sha256":
	default:
		return nil, errors.New("algorithmus nicht erlaubt")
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
			return nil, errors.New("ungültiges c=")
		}
	}
	sig.d, sig.s = strings.ToLower(tg["d"]), strings.ToLower(tg["s"])
	if !dkimDomain(sig.d, 2) || !dkimDomain(sig.s, 1) {
		return nil, errors.New("ungültiges d= oder s=")
	}
	for _, n := range strings.Split(tg["h"], ":") {
		n = strings.ToLower(strings.Trim(n, dkimFWS))
		if !dkimToken(n) || len(sig.headers) >= dkimMaxH {
			return nil, errors.New("ungültiges h=")
		}
		sig.headers = append(sig.headers, n)
	}
	if !slices.Contains(sig.headers, "from") {
		return nil, errors.New("from nicht signiert")
	}
	sig.iDom = sig.d
	if i, ok := tg["i"]; ok {
		at := strings.LastIndexByte(i, '@')
		if at < 0 {
			return nil, errors.New("ungültiges i=")
		}
		sig.iDom = strings.ToLower(i[at+1:])
		if sig.iDom != sig.d && !strings.HasSuffix(sig.iDom, "."+sig.d) {
			return nil, errors.New("i= nicht in d=")
		}
	}
	if q, ok := tg["q"]; ok && !dkimListHas(q, "dns/txt") {
		return nil, errors.New("q= ohne dns/txt")
	}
	if t, ok := tg["t"]; ok {
		if sig.t, ok = dkimTime(t); !ok {
			return nil, errors.New("ungültiges t=")
		}
		sig.hasT = true
	}
	if x, ok := tg["x"]; ok {
		if sig.x, ok = dkimTime(x); !ok {
			return nil, errors.New("ungültiges x=")
		}
		sig.hasX = true
	}
	if sig.bh, err = base64.StdEncoding.DecodeString(dkimNoWS(tg["bh"])); err != nil || len(sig.bh) != sha256.Size {
		return nil, errors.New("ungültiges bh=")
	}
	if sig.b, err = base64.StdEncoding.DecodeString(dkimNoWS(tg["b"])); err != nil || len(sig.b) == 0 || len(sig.b) > dkimMaxRSA/8 {
		return nil, errors.New("ungültiges b=")
	}
	return sig, nil
}

// dkimCheck prüft Body-Hash und Signatur mit dem Schlüssel aus dem DNS.
func dkimCheck(ctx context.Context, m *dkimMsg, idx int, sig *dkimSig, txt TXTLookup) error {
	bh := sha256.Sum256(dkimBody(m.body, sig.bodyRelaxed))
	if subtle.ConstantTimeCompare(bh[:], sig.bh) != 1 {
		return errors.New("body-hash stimmt nicht")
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
			// RFC 8463: Ed25519 signiert den SHA-256-Hash, nicht die Daten selbst
			if ed25519.Verify(k, sum[:], sig.b) {
				return nil
			}
		}
	}
	return errors.New("signatur ungültig")
}

// dkimHeaderData baut die zu hashenden Kopfzeilen: jede aus h= von unten nach oben, fehlende
// zählen leer, zuletzt die Signatur selbst mit leerem b= und ohne CRLF am Ende.
func dkimHeaderData(m *dkimMsg, idx int, names []string, relaxed bool) []byte {
	used := make([]bool, len(m.fields))
	used[idx] = true // die eigene Signatur gab es beim Signieren noch nicht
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

// dkimStripB leert den Wert von b= im rohen Text, "b=" selbst bleibt stehen.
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

// dkimBody kanonisiert den Body. simple: leere Zeilen am Ende weg, genau ein CRLF am Ende,
// leerer Body wird CRLF. relaxed: zusätzlich Leerraum zusammenfassen, leerer Body bleibt leer.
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
	// Zeilen nur aus Leerraum sind jetzt leer und fallen am Ende auch weg
	for bytes.HasSuffix(out, []byte("\r\n\r\n")) {
		out = out[:len(out)-2]
	}
	if bytes.Equal(out, dkimCRLF) {
		return nil
	}
	return out
}

// dkimSqueeze macht aus jeder Folge von SP/HTAB ein SP und entfernt Leerraum am Ende,
// am Anfang nur wenn keepLead nicht gesetzt ist.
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

// dkimKeys holt die Schlüssel zum Selektor. Ein widerrufener oder Test-Schlüssel lässt die
// Signatur sofort scheitern, auch wenn daneben ein brauchbarer Eintrag steht.
func dkimKeys(ctx context.Context, sig *dkimSig, txt TXTLookup) ([]crypto.PublicKey, error) {
	recs, err := txt(ctx, sig.s+"._domainkey."+sig.d)
	if err != nil {
		if de := (*net.DNSError)(nil); !errors.As(err, &de) || !de.IsNotFound {
			return nil, fmt.Errorf("%w: %w", errDKIMTemp, err)
		}
		return nil, fmt.Errorf("dns: %w", err)
	}
	var keys []crypto.PublicKey
	last := errors.New("kein schlüssel im dns")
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

// dkimParseKey liest einen Schlüssel-Eintrag (RFC 6376 3.6.1).
func dkimParseKey(rec string, sig *dkimSig) (crypto.PublicKey, error) {
	tg, err := dkimTags(rec)
	if err != nil {
		return nil, err
	}
	if v, ok := tg["v"]; ok && v != "DKIM1" {
		return nil, errors.New("schlüssel: v= nicht DKIM1")
	}
	p, ok := tg["p"]
	if !ok {
		return nil, errors.New("schlüssel: p= fehlt")
	}
	if p = dkimNoWS(p); p == "" {
		return nil, errDKIMRevoked
	}
	if t, ok := tg["t"]; ok {
		if dkimListHas(t, "y") {
			return nil, errDKIMTestMode
		}
		if dkimListHas(t, "s") && sig.iDom != sig.d {
			return nil, errors.New("schlüssel: t=s verlangt i= gleich d=")
		}
	}
	k := "rsa"
	if v, ok := tg["k"]; ok {
		k = strings.ToLower(v)
	}
	if (k == "rsa") != sig.rsa || (k != "rsa" && k != "ed25519") {
		return nil, errors.New("schlüssel: k= passt nicht zu a=")
	}
	if h, ok := tg["h"]; ok && !dkimListHas(h, "sha256") {
		return nil, errors.New("schlüssel: h= ohne sha256")
	}
	if s, ok := tg["s"]; ok && !dkimListHas(s, "email") && !dkimListHas(s, "*") {
		return nil, errors.New("schlüssel: s= ohne email")
	}
	der, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return nil, errors.New("schlüssel: ungültiges p=")
	}
	if !sig.rsa {
		if len(der) != ed25519.PublicKeySize {
			return nil, errors.New("schlüssel: ed25519 nicht 32 bytes")
		}
		return ed25519.PublicKey(der), nil
	}
	var pub *rsa.PublicKey
	if pk, err := x509.ParsePKIXPublicKey(der); err == nil {
		pub, _ = pk.(*rsa.PublicKey)
	} else if pk, err := x509.ParsePKCS1PublicKey(der); err == nil {
		pub = pk // manche Anbieter veröffentlichen PKCS#1 statt SubjectPublicKeyInfo
	}
	if pub == nil {
		return nil, errors.New("schlüssel: kein rsa-schlüssel")
	}
	if n := pub.N.BitLen(); n < dkimMinRSA || n > dkimMaxRSA {
		return nil, fmt.Errorf("schlüssel: rsa mit %d bit nicht erlaubt", n)
	}
	return pub, nil
}

// dkimTags liest eine Tag-Liste (RFC 6376 3.2). Doppelte Tags machen sie ungültig.
func dkimTags(s string) (map[string]string, error) {
	parts := strings.Split(s, ";")
	if len(parts) > 64 {
		return nil, errors.New("zu viele tags")
	}
	tags := make(map[string]string, len(parts))
	for i, p := range parts {
		if strings.Trim(p, dkimFWS) == "" {
			if i == len(parts)-1 {
				continue // ; am Ende ist erlaubt
			}
			return nil, errors.New("leerer tag")
		}
		name, val, ok := strings.Cut(p, "=")
		name = strings.Trim(name, dkimFWS)
		if !ok || !dkimTagName(name) {
			return nil, errors.New("ungültiger tag")
		}
		if _, dup := tags[name]; dup {
			return nil, fmt.Errorf("tag %s= doppelt", name)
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

// dkimToken prüft einen Kopfzeilen-Namen: sichtbares ASCII ohne Doppelpunkt.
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

// dkimDomain prüft d= und s=: Labels aus a-z, 0-9, - und _, mindestens minLabels davon.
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

// dkimListHas sucht v in einer durch : getrennten Liste.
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
