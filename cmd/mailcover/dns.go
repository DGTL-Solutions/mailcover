package main

import (
	"fmt"

	"github.com/DGTL-Solutions/mailcover/internal/tlsutil"
)

func cmdDNS(cfg config, args []string) error {
	v4, v6 := "<IPv4>", ""
	if len(args) > 0 {
		v4 = args[0]
	}
	if len(args) > 1 {
		v6 = args[1]
	}
	tlsa, err := tlsutil.TLSARecord(cfg.CertFile)
	if err != nil {
		tlsa = "<run mailcover init first>"
	}
	d, h := cfg.Domain, cfg.Hostname
	fmt.Printf(`; DNS for %[1]s (on Cloudflare: everything "DNS only", not proxied)
%[2]s.              A      %[3]s
ssh.%[1]s.            A      %[3]s
%[4]s.            A      %[3]s
`, d, h, v4, cfg.APIHost)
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
; %[5]s only with MAILCOVER_API_LISTEN. Not proxied: Let's Encrypt checks it over TLS-ALPN on 443.
; No AAAA for it unless 443 answers over IPv6, or the certificate check may fail there.
; mailcover signs nothing itself: forwarded mails keep the sender's DKIM signature.
`, d, h, tlsa, v4, cfg.APIHost)
	if v6 != "" {
		fmt.Printf(";   %s  PTR  %s.\n", v6, h)
	}
	return nil
}
