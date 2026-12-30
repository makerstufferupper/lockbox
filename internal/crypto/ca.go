package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// SealedRootCA is serialized and encrypted under the vault's master key in SQLite.
// The private key is never left unencrypted on disk once the vault is initialized.
type SealedRootCA struct {
	CertPEM string `json:"certPem"`
	KeyPEM  string `json:"keyPem"`
}

// LocalCA manages Lockbox's ECDSA P-256 Root CA and fast leaf certificate issuance.
// Security property (A-4): the public cert may be served while locked, but the Root CA
// private key is only decrypted into RAM while the vault is unlocked and wiped on Lock().
type LocalCA struct {
	mu          sync.RWMutex
	caCert      *x509.Certificate
	caCertPEM   string
	fingerprint string
	caKey       *ecdsa.PrivateKey
	leafCache   map[string]*tls.Certificate
	leafOrder   []string
}

func NewLocalCA() *LocalCA {
	return &LocalCA{
		leafCache: make(map[string]*tls.Certificate),
	}
}

// GenerateRootCA creates a fresh 10-year ECDSA P-256 Root CA in memory and returns
// its PEM pair so the vault can seal the private key into encrypted storage.
func GenerateRootCA() (SealedRootCA, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return SealedRootCA{}, fmt.Errorf("generate ca key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return SealedRootCA{}, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Lockbox Local Root CA",
			Organization: []string{"Lockbox"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return SealedRootCA{}, fmt.Errorf("create ca cert: %w", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return SealedRootCA{}, fmt.Errorf("marshal ca key: %w", err)
	}
	defer ZeroBytes(keyDER)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	return SealedRootCA{CertPEM: certPEM, KeyPEM: keyPEM}, nil
}

// LoadPublicCert loads only the public CA certificate (safe even while vault is locked).
func (c *LocalCA) LoadPublicCert(certPEM string) error {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return errors.New("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA certificate: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.caCert = cert
	c.caCertPEM = certPEM
	c.fingerprint = formatFingerprint(cert.Raw)
	return nil
}

// LoadUnlocked loads both the public certificate and decrypted private key into RAM.
func (c *LocalCA) LoadUnlocked(material SealedRootCA) error {
	if err := c.LoadPublicCert(material.CertPEM); err != nil {
		return err
	}
	block, _ := pem.Decode([]byte(material.KeyPEM))
	if block == nil {
		return errors.New("invalid CA private key PEM")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA private key: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.caKey = key
	return nil
}

// Lock wipes the private key and all cached leaf certificates from memory.
func (c *LocalCA) Lock() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.caKey != nil && c.caKey.D != nil {
		c.caKey.D.SetInt64(0)
	}
	c.caKey = nil
	c.leafCache = make(map[string]*tls.Certificate)
	c.leafOrder = nil
}

func (c *LocalCA) HasPublicCert() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.caCert != nil
}

func (c *LocalCA) IsUnlocked() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.caCert != nil && c.caKey != nil
}

func (c *LocalCA) CertPEM() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.caCertPEM
}

func (c *LocalCA) FingerprintSHA256() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.fingerprint
}

// GetOrCreateLeafCert issues (or returns a cached) ECDSA P-256 leaf cert for hostname/IP.
func (c *LocalCA) GetOrCreateLeafCert(hostname string) (*tls.Certificate, error) {
	normalized := strings.ToLower(strings.Trim(strings.TrimSpace(hostname), "[]"))
	if normalized == "" {
		return nil, errors.New("empty hostname for leaf cert")
	}

	c.mu.RLock()
	if cached, ok := c.leafCache[normalized]; ok && c.caKey != nil {
		c.mu.RUnlock()
		return cached, nil
	}
	caCert := c.caCert
	caKey := c.caKey
	c.mu.RUnlock()

	if caCert == nil || caKey == nil {
		return nil, errors.New("CA is locked; unlock the vault first")
	}

	tlsCert, err := signServerCert(caCert, caKey, []string{normalized}, 365*24*time.Hour)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.caKey == nil {
		return nil, errors.New("CA locked during signing")
	}
	if existing, ok := c.leafCache[normalized]; ok {
		return existing, nil
	}
	if len(c.leafOrder) >= 256 {
		oldest := c.leafOrder[0]
		c.leafOrder = c.leafOrder[1:]
		delete(c.leafCache, oldest)
	}
	c.leafCache[normalized] = tlsCert
	c.leafOrder = append(c.leafOrder, normalized)
	return tlsCert, nil
}

// IssueServerCertToDisk writes a signed server leaf certificate & key (0600) for Lockbox's
// own native HTTPS listener. Because this is only a leaf cert (not the Root CA key),
// Lockbox can serve HTTPS even before the vault is unlocked.
func (c *LocalCA) IssueServerCertToDisk(certsDir string, hosts []string) (certPath, keyPath string, err error) {
	c.mu.RLock()
	caCert := c.caCert
	caKey := c.caKey
	c.mu.RUnlock()
	if caCert == nil || caKey == nil {
		return "", "", errors.New("CA is locked")
	}
	return writeServerCert(certsDir, caCert, caKey, hosts)
}

// EnsureBootstrapServerCert ensures a TLS server cert exists on disk for native HTTPS mode
// even on first boot before the vault has been initialized. Once the vault is initialized,
// IssueServerCertToDisk replaces it with a cert signed by Lockbox's sealed Local Root CA.
func EnsureBootstrapServerCert(certsDir string, hosts []string) (certPath, keyPath string, err error) {
	certPath = filepath.Join(certsDir, "server.crt.pem")
	keyPath = filepath.Join(certsDir, "server.key.pem")
	if _, err1 := os.Stat(certPath); err1 == nil {
		if _, err2 := os.Stat(keyPath); err2 == nil {
			return certPath, keyPath, nil
		}
	}
	// Generate a temporary self-signed ECDSA server cert for the unlock/init screen
	return writeServerCert(certsDir, nil, nil, hosts)
}

func writeServerCert(certsDir string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, hosts []string) (string, string, error) {
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create certs dir: %w", err)
	}
	if len(hosts) == 0 {
		hosts = []string{"localhost", "127.0.0.1", "::1"}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := randomSerial()
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   hosts[0],
			Organization: []string{"Lockbox"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		h = strings.Trim(strings.TrimSpace(h), "[]")
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}

	parent := tmpl
	signer := priv
	if caCert != nil && caKey != nil {
		parent = caCert
		signer = caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &priv.PublicKey, signer)
	if err != nil {
		return "", "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	defer ZeroBytes(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath := filepath.Join(certsDir, "server.crt.pem")
	keyPath := filepath.Join(certsDir, "server.key.pem")
	if caCert != nil {
		caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})
		certPEM = append(certPEM, caPEM...)
		_ = os.WriteFile(filepath.Join(certsDir, "ca.crt.pem"), caPEM, 0o644)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

func signServerCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, hosts []string, ttl time.Duration) (*tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: hosts[0],
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{
		Certificate: [][]byte{der, caCert.Raw},
		PrivateKey:  priv,
		Leaf:        parsed,
	}, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		return big.NewInt(1), nil
	}
	return n, nil
}

func formatFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(h)/2)
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}
