package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"
)

// Self-signed certificate for inbound STARTTLS. Senders with DANE verify it via the
// TLSA record (3 1 1 = hash of the public key), without a certificate authority, without port 80.
func writeSelfSigned(certFile, keyFile, hostname string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hostname},
		DNSNames:     []string{hostname},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func tlsaRecord(certFile string) (string, error) {
	b, err := os.ReadFile(certFile)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", errors.New("no readable certificate")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "3 1 1 " + hex.EncodeToString(sum[:]), nil
}

func cmdDNS(cfg config, args []string) error {
	v4, v6 := "<IPv4>", ""
	if len(args) > 0 {
		v4 = args[0]
	}
	if len(args) > 1 {
		v6 = args[1]
	}
	tlsa, err := tlsaRecord(cfg.CertFile)
	if err != nil {
		tlsa = "<run mailcover init first>"
	}
	d, h := cfg.Domain, cfg.Hostname
	fmt.Printf(`; DNS for %[1]s (on Cloudflare: everything "DNS only", not proxied)
%[2]s.              A      %[3]s
ssh.%[1]s.            A      %[3]s
`, d, h, v4)
	if v6 != "" {
		fmt.Printf("%s.              AAAA   %s\n", h, v6)
		fmt.Printf("ssh.%s.            AAAA   %s\n", d, v6)
	}
	fmt.Printf(`%[1]s.                MX     10 %[2]s.
%[1]s.                TXT    "v=spf1 a:%[2]s -all"
_dmarc.%[1]s.         TXT    "v=DMARC1; p=reject; adkim=s; aspf=s"
_25._tcp.%[2]s.       TLSA   %[3]s
_smtp._tls.%[1]s.     TXT    "v=TLSRPTv1; rua=mailto:postmaster@%[1]s"

; Set at the provider of the IP (reverse DNS):
;   %[4]s  PTR  %[2]s.
; TLSA only works with DNSSEC. Enable DNSSEC at Hetzner (konsoleH) or Cloudflare.
; mailcover signs nothing itself: forwarded mails keep the sender's DKIM signature.
`, d, h, tlsa, v4)
	if v6 != "" {
		fmt.Printf(";   %s  PTR  %s.\n", v6, h)
	}
	return nil
}
