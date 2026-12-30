package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	canaryPlaintext   = "lockbox:vault:canary:v2"
	canaryPlaintextV1 = "lockbox:vault:canary:v1"
)

// KDFParams stores Argon2id parameters persisted in vault_meta.
type KDFParams struct {
	Algorithm   string `json:"algorithm"`
	Salt        string `json:"salt"` // base64
	Memory      uint32 `json:"memory"`
	Passes      uint32 `json:"passes"`
	Parallelism uint8  `json:"parallelism"`
	TagLength   uint32 `json:"tagLength"`
}

// EncryptedBlob stores an AES-256-GCM ciphertext alongside its 96-bit nonce.
type EncryptedBlob struct {
	Ciphertext string `json:"ciphertext"` // base64 (ciphertext || tag)
	Nonce      string `json:"nonce"`      // base64 (12 bytes)
}

// EncryptedEnvelope implements envelope encryption: each secret gets a unique random
// 256-bit DEK wrapped by the vault's Master KEK using AES-256-GCM.
type EncryptedEnvelope struct {
	Version    int    `json:"v"`
	WrappedDEK string `json:"wrappedDek"` // base64
	DEKNonce   string `json:"dekNonce"`   // base64
	Ciphertext string `json:"ciphertext"` // base64
	Nonce      string `json:"nonce"`      // base64
}

func DefaultKDFParams() (KDFParams, error) {
	return NewKDFParams(64*1024, 3, 1)
}

func NewKDFParams(memory, passes uint32, parallelism uint8) (KDFParams, error) {
	if memory == 0 {
		memory = 64 * 1024
	}
	if passes == 0 {
		passes = 3
	}
	if parallelism == 0 {
		parallelism = 1
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return KDFParams{}, fmt.Errorf("generate salt: %w", err)
	}
	return KDFParams{
		Algorithm:   "argon2id",
		Salt:        base64.StdEncoding.EncodeToString(salt),
		Memory:      memory,
		Passes:      passes,
		Parallelism: parallelism,
		TagLength:   32,
	}, nil
}

func DeriveMasterKey(passphrase string, params KDFParams) ([]byte, error) {
	if params.Algorithm != "argon2id" {
		return nil, fmt.Errorf("unsupported KDF algorithm: %s", params.Algorithm)
	}
	salt, err := base64.StdEncoding.DecodeString(params.Salt)
	if err != nil {
		return nil, fmt.Errorf("decode salt: %w", err)
	}
	key := argon2.IDKey([]byte(passphrase), salt, params.Passes, params.Memory, params.Parallelism, params.TagLength)
	return key, nil
}

func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func EncryptAESGCM(plaintext, key []byte) (EncryptedBlob, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return EncryptedBlob{}, fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return EncryptedBlob{}, fmt.Errorf("new gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return EncryptedBlob{}, fmt.Errorf("generate nonce: %w", err)
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	return EncryptedBlob{
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
	}, nil
}

func DecryptAESGCM(blob EncryptedBlob, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(blob.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(blob.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, errors.New("decryption failed")
	}
	return pt, nil
}

func CreateCanary(masterKey []byte) (EncryptedBlob, error) {
	return EncryptAESGCM([]byte(canaryPlaintext), masterKey)
}

func VerifyCanary(canary EncryptedBlob, masterKey []byte) bool {
	pt, err := DecryptAESGCM(canary, masterKey)
	if err != nil {
		return false
	}
	defer ZeroBytes(pt)
	v2 := subtle.ConstantTimeCompare(pt, []byte(canaryPlaintext)) == 1
	v1 := subtle.ConstantTimeCompare(pt, []byte(canaryPlaintextV1)) == 1
	return v2 || v1
}

// ConvertV1BlobToV2 re-frames a Node.js v0.1 EncryptedBlob ({ciphertext, iv, tag})
// into Go v2 EncryptedBlob ({ciphertext: ct||tag, nonce: iv}) without decrypting it.
func ConvertV1BlobToV2(rawJSON string) (EncryptedBlob, error) {
	var v1 struct {
		Ciphertext string `json:"ciphertext"`
		IV         string `json:"iv"`
		Tag        string `json:"tag"`
		Nonce      string `json:"nonce"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &v1); err != nil {
		return EncryptedBlob{}, fmt.Errorf("parse blob: %w", err)
	}
	if v1.Nonce != "" && v1.Tag == "" {
		return EncryptedBlob{Ciphertext: v1.Ciphertext, Nonce: v1.Nonce}, nil
	}
	ct, err := base64.StdEncoding.DecodeString(v1.Ciphertext)
	if err != nil {
		return EncryptedBlob{}, fmt.Errorf("decode v1 ciphertext: %w", err)
	}
	tag, err := base64.StdEncoding.DecodeString(v1.Tag)
	if err != nil {
		return EncryptedBlob{}, fmt.Errorf("decode v1 tag: %w", err)
	}
	combined := append(ct, tag...)
	return EncryptedBlob{
		Ciphertext: base64.StdEncoding.EncodeToString(combined),
		Nonce:      v1.IV,
	}, nil
}

// ConvertV1EnvelopeToV2 re-frames a Node.js v0.1 EncryptedEnvelope into Go v2 format
// with zero knowledge of the master passphrase or plaintext secret.
func ConvertV1EnvelopeToV2(rawJSON string) (EncryptedEnvelope, error) {
	var raw struct {
		Version    int    `json:"v"`
		WrappedDEK string `json:"wrappedDek"`
		DEKIV      string `json:"dekIv"`
		DEKTag     string `json:"dekTag"`
		DEKNonce   string `json:"dekNonce"`
		Ciphertext string `json:"ciphertext"`
		IV         string `json:"iv"`
		Tag        string `json:"tag"`
		Nonce      string `json:"nonce"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &raw); err != nil {
		return EncryptedEnvelope{}, fmt.Errorf("parse envelope: %w", err)
	}
	if raw.Version == 2 && raw.DEKNonce != "" && raw.Nonce != "" {
		return EncryptedEnvelope{
			Version:    2,
			WrappedDEK: raw.WrappedDEK,
			DEKNonce:   raw.DEKNonce,
			Ciphertext: raw.Ciphertext,
			Nonce:      raw.Nonce,
		}, nil
	}
	dekBlob, err := ConvertV1BlobToV2(mustMarshalStrings(raw.WrappedDEK, raw.DEKIV, raw.DEKTag))
	if err != nil {
		return EncryptedEnvelope{}, fmt.Errorf("convert wrappedDek: %w", err)
	}
	dataBlob, err := ConvertV1BlobToV2(mustMarshalStrings(raw.Ciphertext, raw.IV, raw.Tag))
	if err != nil {
		return EncryptedEnvelope{}, fmt.Errorf("convert data ciphertext: %w", err)
	}
	return EncryptedEnvelope{
		Version:    2,
		WrappedDEK: dekBlob.Ciphertext,
		DEKNonce:   dekBlob.Nonce,
		Ciphertext: dataBlob.Ciphertext,
		Nonce:      dataBlob.Nonce,
	}, nil
}

func mustMarshalStrings(ct, iv, tag string) string {
	b, _ := json.Marshal(map[string]string{"ciphertext": ct, "iv": iv, "tag": tag})
	return string(b)
}

// SealJSON encrypts any JSON-serializable payload with a fresh 256-bit DEK wrapped by masterKey.
func SealJSON(payload any, masterKey []byte) (EncryptedEnvelope, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return EncryptedEnvelope{}, fmt.Errorf("marshal payload: %w", err)
	}
	defer ZeroBytes(raw)

	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return EncryptedEnvelope{}, fmt.Errorf("generate dek: %w", err)
	}
	defer ZeroBytes(dek)

	wrapped, err := EncryptAESGCM(dek, masterKey)
	if err != nil {
		return EncryptedEnvelope{}, err
	}
	data, err := EncryptAESGCM(raw, dek)
	if err != nil {
		return EncryptedEnvelope{}, err
	}
	return EncryptedEnvelope{
		Version:    2,
		WrappedDEK: wrapped.Ciphertext,
		DEKNonce:   wrapped.Nonce,
		Ciphertext: data.Ciphertext,
		Nonce:      data.Nonce,
	}, nil
}

// UnsealJSON decrypts an EncryptedEnvelope into target.
func UnsealJSON(env EncryptedEnvelope, masterKey []byte, target any) error {
	dek, err := DecryptAESGCM(EncryptedBlob{
		Ciphertext: env.WrappedDEK,
		Nonce:      env.DEKNonce,
	}, masterKey)
	if err != nil {
		return fmt.Errorf("unwrap dek: %w", err)
	}
	defer ZeroBytes(dek)

	pt, err := DecryptAESGCM(EncryptedBlob{
		Ciphertext: env.Ciphertext,
		Nonce:      env.Nonce,
	}, dek)
	if err != nil {
		return fmt.Errorf("decrypt payload: %w", err)
	}
	defer ZeroBytes(pt)

	if err := json.Unmarshal(pt, target); err != nil {
		return fmt.Errorf("unmarshal payload: %w", err)
	}
	return nil
}

// GenerateAgentToken mints a 192-bit random agent Bearer token prefixed with "lbx_".
func GenerateAgentToken() (token, prefix, hash string, err error) {
	buf := make([]byte, 24)
	if _, err = io.ReadFull(rand.Reader, buf); err != nil {
		return "", "", "", err
	}
	token = "lbx_" + hex.EncodeToString(buf)
	prefix = token[:12]
	hash = HashToken(token)
	return token, prefix, hash, nil
}

// GenerateAdminSessionToken mints a 256-bit random admin session token prefixed with "lba_".
func GenerateAdminSessionToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return "lba_" + hex.EncodeToString(buf), nil
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func ConstantTimeStringEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

var nonSlugRe = regexp.MustCompile(`[^a-z0-9]+`)

func Slugify(input string) string {
	s := strings.ToLower(strings.TrimSpace(input))
	s = nonSlugRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 48 {
		s = strings.TrimRight(s[:48], "-")
	}
	if s == "" {
		return "secret"
	}
	return s
}
