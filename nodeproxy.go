package main

// mailcover nodeproxy: TLS to the Monero node for monero-wallet-rpc. The wallet can only verify certificates
// securely via a pinned fingerprint, and that breaks on every renewal (Let's Encrypt: every few
// weeks). With a CA file it does not check the hostname, so any valid certificate would do. That is why
// the wallet talks plain text to this proxy on 127.0.0.1, and the proxy sets up TLS with full verification
// (system CAs, hostname) to the node's fixed IP.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"
)

func cmdNodeProxy(args []string) error {
	if len(args) != 3 {
		return errors.New("usage: mailcover nodeproxy <listen 127.0.0.1:port> <host:port> <ip>")
	}
	host, port, err := net.SplitHostPort(args[1])
	if err != nil {
		return err
	}
	ip := net.ParseIP(args[2])
	if ip == nil {
		return fmt.Errorf("not an IP: %s", args[2])
	}
	l, err := net.Listen("tcp", args[0])
	if err != nil {
		return err
	}
	p := &nodeProxy{target: net.JoinHostPort(ip.String(), port), tls: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	return p.serve(l)
}

type nodeProxy struct {
	target string
	tls    *tls.Config
	dial   func(ctx context.Context, network, addr string) (net.Conn, error) // nil = net.Dialer
}

func (p *nodeProxy) serve(l net.Listener) error {
	sem := make(chan struct{}, 16)
	for {
		c, err := l.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			if err := p.handle(c); err != nil {
				log.Printf("nodeproxy: %v", err)
			}
		}()
	}
}

func (p *nodeProxy) handle(c net.Conn) error {
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dial := p.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	raw, err := dial(ctx, "tcp", p.target)
	if err != nil {
		return err
	}
	t := tls.Client(raw, p.tls)
	if err := t.HandshakeContext(ctx); err != nil {
		raw.Close()
		return err
	}
	defer t.Close()
	// If one side hangs, the connection ends after 10 minutes without data
	idle := func(conns ...net.Conn) {
		for _, x := range conns {
			x.SetDeadline(time.Now().Add(10 * time.Minute))
		}
	}
	idle(c, t)
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				idle(c, t)
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		// Pass on the half-close, otherwise the other side keeps waiting
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.SetDeadline(time.Now())
		}
	}
	wg.Add(2)
	go cp(t, c)
	go cp(c, t)
	wg.Wait()
	return nil
}
