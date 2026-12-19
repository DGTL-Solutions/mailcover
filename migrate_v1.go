//go:build migrate

package main

// Einmalige Umstellung einer Tabelle von MCOVER01 (ein Owner-Key) auf MCOVER02 (Owner-Plätze).
// Nur mit "go build -tags migrate" enthalten:  echo <owner-key> | mailcover migrate-v1

import (
	"bufio"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

func init() {
	if len(os.Args) < 2 || os.Args[1] != "migrate-v1" {
		return
	}
	if err := migrateV1(); err != nil {
		fmt.Fprintln(os.Stderr, "Fehler:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func migrateV1() error {
	dir := os.Getenv("MAILCOVER_DATA")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
	if err != nil || len(key) != 32 {
		return fmt.Errorf("Owner-Key auf stdin erwartet")
	}
	old, err := os.ReadFile(filepath.Join(dir, dataFile))
	if err != nil {
		return err
	}
	const oldHeader = 8 + nonceLen + bitmapLen + tagLen
	if string(old[:8]) != "MCOVER01" || len(old) != oldHeader+slotCount*recLen {
		return fmt.Errorf("keine MCOVER01-Tabelle")
	}
	k, _ := hkdf.Key(sha256.New, key, []byte(salt), "bitmap", chacha20poly1305.KeySize)
	aead, _ := chacha20poly1305.NewX(k)
	h := old[8:oldHeader]
	bm, err := aead.Open(nil, h[:nonceLen], h[nonceLen:], []byte("MCOVER01"))
	if err != nil {
		return ErrOwnerKey
	}
	data, err := newTableData(key)
	if err != nil {
		return err
	}
	copy(data[headerLen:], old[oldHeader:])
	t, err := parseTable(data)
	if err != nil {
		return err
	}
	nb, err := t.openBitmap(key)
	if err != nil {
		return err
	}
	copy(nb, bm)
	n := 0
	for i := 0; i < slotCount; i++ {
		if bit(bm, i) {
			n++
		}
	}
	t.sealBitmap(nb)
	if err := writeAtomic(dir, t.data); err != nil {
		return err
	}
	fmt.Printf("umgestellt: %d belegte Plätze übernommen\n", n)
	return nil
}
