package main

import (
	"crypto/hkdf"
	"crypto/sha256"
)

// paymentID derives the payment ID from the voucher: 8 bytes HKDF-SHA256(voucher, salt "mailcover-v2", info "mailcover/v2/payment-id").
func paymentID(voucher string) [8]byte {
	k, _ := hkdf.Key(sha256.New, []byte(voucher), []byte("mailcover-v2"), "mailcover/v2/payment-id", 8)
	return [8]byte(k)
}
