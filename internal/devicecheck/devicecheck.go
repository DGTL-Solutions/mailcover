// Package devicecheck asks Apple whether an iPhone already had its free aliases. Apple keeps two bits per
// device and developer team; bit 0 means "had them". We learn nothing about the device and store nothing.
package devicecheck

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const production = "https://api.devicecheck.apple.com"

var (
	ErrUsed    = errors.New("this iPhone already had its free aliases")
	ErrInvalid = errors.New("this iPhone was not recognised by Apple")
)

// Client talks to Apple's DeviceCheck server.
type Client struct {
	KeyID, TeamID string
	Base          string
	HTTP          *http.Client
	key           *ecdsa.PrivateKey
	mu            sync.Mutex // one claim at a time, so that two calls cannot both find the bit unset
}

// New reads the DeviceCheck signing key (.p8 from the developer account: PKCS #8, P-256).
func New(p8 []byte, keyID, teamID string) (*Client, error) {
	block, _ := pem.Decode(p8)
	if block == nil {
		return nil, errors.New("devicecheck key: no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("devicecheck key: %w", err)
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve.Params().BitSize != 256 {
		return nil, errors.New("devicecheck key: not a P-256 key")
	}
	if len(keyID) != 10 || len(teamID) != 10 {
		return nil, errors.New("devicecheck: key ID and team ID have 10 characters")
	}
	return &Client{KeyID: keyID, TeamID: teamID, Base: production, key: ec, HTTP: &http.Client{Timeout: 10 * time.Second}}, nil
}

// Claim marks the device behind token as served. ErrUsed if it was already.
func (c *Client) Claim(token string) error {
	if _, err := base64.StdEncoding.DecodeString(token); err != nil || token == "" {
		return ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	body, err := c.call("/v1/query_two_bits", map[string]any{"device_token": token})
	if err != nil {
		return err
	}
	var bits struct {
		Bit0 bool `json:"bit0"`
		Bit1 bool `json:"bit1"`
	}
	// A device without any bits yet is answered with plain text instead of JSON.
	if !strings.HasPrefix(string(body), "Failed to find bit state") {
		if err := json.Unmarshal(body, &bits); err != nil {
			return fmt.Errorf("devicecheck: unexpected answer: %w", err)
		}
	}
	if bits.Bit0 {
		return ErrUsed
	}
	_, err = c.call("/v1/update_two_bits", map[string]any{"device_token": token, "bit0": true, "bit1": bits.Bit1})
	return err
}

func (c *Client) call(path string, body map[string]any) ([]byte, error) {
	now := time.Now()
	id := make([]byte, 16)
	rand.Read(id)
	body["transaction_id"] = base64.RawURLEncoding.EncodeToString(id)
	body["timestamp"] = now.UnixMilli()
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, c.Base+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	jwt, err := c.jwt(now)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("devicecheck: %w", err)
	}
	defer res.Body.Close()
	out, err := io.ReadAll(io.LimitReader(res.Body, 4<<10))
	if err != nil {
		return nil, fmt.Errorf("devicecheck: %w", err)
	}
	switch res.StatusCode {
	case http.StatusOK:
		return out, nil
	case http.StatusBadRequest:
		return nil, ErrInvalid
	}
	return nil, fmt.Errorf("devicecheck: Apple answered %d", res.StatusCode)
}

func (c *Client) jwt(now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": c.KeyID})
	claims, _ := json.Marshal(map[string]any{"iss": c.TeamID, "iat": now.Unix()})
	signing := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + enc.EncodeToString(sig), nil
}
