package pay

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/store"
)

// Rate is the XMR/EUR ask in euro cents per XMR. Fetch on a fixed schedule,
// never as a side effect of a purchase or redemption.
type Rate struct {
	Cents uint64
	At    time.Time
}

var errRate = errors.New("XMR/EUR price unavailable, try again in a few minutes")

func readRate(r io.Reader) (uint64, error) {
	var data struct {
		Error  []string
		Result struct {
			Pair struct {
				Ask []string `json:"a"`
				Bid []string `json:"b"`
			} `json:"XXMRZEUR"`
		}
	}
	if err := json.NewDecoder(io.LimitReader(r, 16384)).Decode(&data); err != nil || len(data.Error) != 0 || len(data.Result.Pair.Ask) == 0 || len(data.Result.Pair.Bid) == 0 {
		return 0, errRate
	}
	parse := func(s string) uint64 {
		whole, _, _ := strings.Cut(s, ".")
		if len(whole) > 5 {
			return 0
		}
		v, err := parseXMR(s)
		if err != nil {
			return 0
		}
		return v / 10_000_000_000
	}
	ask, bid := parse(data.Result.Pair.Ask[0]), parse(data.Result.Pair.Bid[0])
	if bid < 1000 || ask > 1_000_000 || ask < bid || ask*100 > bid*105 {
		return 0, errRate
	}
	return ask, nil
}

type EuroPrices struct {
	DB   *store.DB
	Rate atomic.Pointer[Rate]
}

func (e *EuroPrices) Run(ctx context.Context) {
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.kraken.com/0/public/Ticker?pair=XMREUR", nil)
		if res, err := client.Do(req); err == nil {
			if res.StatusCode == http.StatusOK {
				if cents, err := readRate(res.Body); err == nil {
					e.Rate.Store(&Rate{cents, time.Now()})
				}
			}
			res.Body.Close()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (e *EuroPrices) amount(pkg uint32, now time.Time) (uint64, error) {
	var cents uint64
	switch pkg {
	case 100:
		cents = 649
	case 500:
		cents = 1299
	default:
		return 0, errors.New("packages: 100 or 500")
	}
	if e == nil {
		return 0, errRate
	}
	r := e.Rate.Load()
	if r == nil || r.Cents == 0 || now.Before(r.At) || now.Sub(r.At) > 15*time.Minute {
		return 0, errRate
	}
	// Round down to a millionth of an XMR.
	return cents * 1_000_000 / r.Cents * 1_000_000, nil
}

// The price travels with the voucher. A different prefix keeps old g100
// payments at their original price. No quote database or buyer identifier.
func (p *Pay) euroQuote(pkg uint32) (string, uint64, error) {
	amount, err := p.Euro.amount(pkg, time.Now())
	if err != nil {
		return "", 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), viewFor)
	defer cancel()
	v, err := p.scan(ctx)
	if err != nil {
		return "", 0, err
	}
	until := min(v.hs[0], v.hs[1]) + blocksPerDay
	b := make([]byte, 16, 52)
	rand.Read(b)
	b = binary.BigEndian.AppendUint32(b, pkg)
	b = binary.BigEndian.AppendUint64(b, amount)
	b = binary.BigEndian.AppendUint64(b, until)
	b = append(b, p.Euro.DB.QuoteTag(b)...)
	return "m-" + store.B32.EncodeToString(b), amount, nil
}

func (e *EuroPrices) open(v string) (pkg uint32, amount, until uint64, err error) {
	if e == nil || len(v) != 2+store.B32.EncodedLen(52) || !strings.HasPrefix(v, "m-") {
		return 0, 0, 0, errVoucher
	}
	b, err := store.B32.DecodeString(v[2:])
	if err != nil || len(b) != 52 || store.B32.EncodeToString(b) != v[2:] || !hmac.Equal(b[36:], e.DB.QuoteTag(b[:36])) {
		return 0, 0, 0, errVoucher
	}
	return binary.BigEndian.Uint32(b[16:]), binary.BigEndian.Uint64(b[20:]), binary.BigEndian.Uint64(b[28:]), nil
}
