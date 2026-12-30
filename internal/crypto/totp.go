package crypto

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type TOTPConfig struct {
	Secret    string
	Digits    int
	Period    int
	Algorithm string // sha1, sha256, sha512
}

type TOTPResult struct {
	Code             string `json:"code"`
	RemainingSeconds int    `json:"remainingSeconds"`
	Period           int    `json:"period"`
}

func ParseTOTPInput(input string) (TOTPConfig, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return TOTPConfig{}, errors.New("empty TOTP secret")
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "otpauth://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return TOTPConfig{}, fmt.Errorf("invalid otpauth URI: %w", err)
		}
		q := u.Query()
		secret := strings.TrimSpace(q.Get("secret"))
		if secret == "" {
			return TOTPConfig{}, errors.New("otpauth URI is missing secret parameter")
		}
		digits := 6
		if d := q.Get("digits"); d != "" {
			if n, err := strconv.Atoi(d); err == nil && (n == 6 || n == 8) {
				digits = n
			}
		}
		period := 30
		if p := q.Get("period"); p != "" {
			if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 300 {
				period = n
			}
		}
		alg := strings.ToLower(strings.TrimSpace(q.Get("algorithm")))
		switch alg {
		case "sha256", "sha512":
		default:
			alg = "sha1"
		}
		return TOTPConfig{
			Secret:    secret,
			Digits:    digits,
			Period:    period,
			Algorithm: alg,
		}, nil
	}

	return TOTPConfig{
		Secret:    trimmed,
		Digits:    6,
		Period:    30,
		Algorithm: "sha1",
	}, nil
}

func DecodeBase32(input string) ([]byte, error) {
	var cleaned strings.Builder
	for _, r := range strings.ToUpper(input) {
		if (r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7') {
			cleaned.WriteRune(r)
		}
	}
	s := cleaned.String()
	if s == "" {
		return nil, errors.New("invalid Base32 TOTP secret")
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
}

// GenerateTOTP computes an RFC 6238 TOTP code at the given timestamp.
func GenerateTOTP(secretOrURI string, now time.Time) (TOTPResult, error) {
	cfg, err := ParseTOTPInput(secretOrURI)
	if err != nil {
		return TOTPResult{}, err
	}
	key, err := DecodeBase32(cfg.Secret)
	if err != nil {
		return TOTPResult{}, err
	}
	defer ZeroBytes(key)

	epoch := now.Unix()
	counter := uint64(epoch / int64(cfg.Period))

	var counterBuf [8]byte
	binary.BigEndian.PutUint64(counterBuf[:], counter)

	var hFn func() hash.Hash
	switch cfg.Algorithm {
	case "sha256":
		hFn = sha256.New
	case "sha512":
		hFn = sha512.New
	default:
		hFn = sha1.New
	}

	mac := hmac.New(hFn, key)
	mac.Write(counterBuf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	codeNum := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	mod := uint32(math.Pow10(cfg.Digits))
	code := fmt.Sprintf("%0*d", cfg.Digits, codeNum%mod)
	remaining := cfg.Period - int(epoch%int64(cfg.Period))

	return TOTPResult{
		Code:             code,
		RemainingSeconds: remaining,
		Period:           cfg.Period,
	}, nil
}
