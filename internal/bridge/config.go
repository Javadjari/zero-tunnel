package bridge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Exit struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	IP   string `json:"ip"`
}
type Remote struct {
	Transport   string            `json:"transport,omitempty"`
	SocksExits  map[string]string `json:"socks_exits,omitempty"`
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Address     string            `json:"address"`
	Token       string            `json:"token"`
	Fingerprint string            `json:"fingerprint"`
}
type Mapping struct {
	Name     string `json:"name"`
	Listen   string `json:"listen"`
	RemoteID string `json:"remote_id"`
	ExitID   string `json:"exit_id"`
}
type APIKey struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Token   string `json:"token"`
	SSHPort int    `json:"ssh_port"`
}
type Config struct {
	APIKeys      []APIKey  `json:"api_keys,omitempty"`
	LegacyTokens []string  `json:"legacy_tokens,omitempty"`
	SSHPort      int       `json:"ssh_port,omitempty"`
	Role         string    `json:"role"`
	Listen       string    `json:"listen,omitempty"`
	Token        string    `json:"token,omitempty"`
	Cert         string    `json:"cert,omitempty"`
	Key          string    `json:"key,omitempty"`
	Exits        []Exit    `json:"exits,omitempty"`
	Remotes      []Remote  `json:"remotes,omitempty"`
	Mappings     []Mapping `json:"mappings,omitempty"`
	// Private destinations are blocked unless explicitly enabled in the config.
	AllowPrivate bool `json:"allow_private,omitempty"`
}

func LoadConfig(path string) (Config, error) {
	var c Config
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(data, &c)
	if err != nil {
		return c, err
	}
	return c, c.Validate()
}
func validAddr(s string, local bool) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("invalid TCP port")
	}
	if local && (net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback()) {
		return errors.New("SOCKS listener must use a loopback IP")
	}
	return nil
}
func (c Config) Validate() error {
	if c.Role == "foreign" {
		if len(c.APIKeys) > 8 {
			return errors.New("at most eight additional API keys are supported")
		}
		keyIDs, keyTokens, keyPorts := map[string]bool{}, map[string]bool{c.Token: true}, map[int]bool{c.SSHPort: true}
		for _, token := range c.LegacyTokens {
			keyTokens[token] = true
		}
		for _, key := range c.APIKeys {
			id, err := hex.DecodeString(key.ID)
			if err != nil || len(id) != 6 || keyIDs[key.ID] || len(key.Token) != 20 || keyTokens[key.Token] || strings.TrimSpace(key.Name) == "" || len([]rune(key.Name)) > 80 || key.SSHPort < 1024 || key.SSHPort > 65535 || keyPorts[key.SSHPort] {
				return errors.New("invalid or duplicate named API key")
			}
			keyIDs[key.ID], keyTokens[key.Token], keyPorts[key.SSHPort] = true, true, true
		}
		if err := validAddr(c.Listen, false); err != nil {
			return err
		}
		if !validToken(c.Token) {
			return errors.New("API token must be 20 characters, or a legacy key of 32 to 256 characters")
		}
		for _, token := range c.LegacyTokens {
			if !validToken(token) {
				return errors.New("invalid legacy API token")
			}
		}
		if c.SSHPort != 0 && (c.SSHPort < 1024 || c.SSHPort > 65535) {
			return errors.New("invalid SSH transport port")
		}
		if _, err := tls.LoadX509KeyPair(c.Cert, c.Key); err != nil {
			return err
		}
		ids := map[string]bool{}
		if len(c.Exits) == 0 {
			return errors.New("at least one exit IP is required")
		}
		for _, e := range c.Exits {
			ip := net.ParseIP(e.IP)
			if e.ID == "" || ids[e.ID] || ip == nil || !ip.IsGlobalUnicast() {
				return fmt.Errorf("invalid or duplicate exit: %s", e.ID)
			}
			ids[e.ID] = true
		}
	} else if c.Role == "iran" {
		remotes := map[string]bool{}
		for _, r := range c.Remotes {
			if r.ID == "" || remotes[r.ID] || !validToken(r.Token) {
				return errors.New("invalid or duplicate remote")
			}
			if err := validAddr(r.Address, false); err != nil {
				return err
			}
			if (r.Transport == "hedioum") != (len(r.SocksExits) > 0) || len(r.SocksExits) > 16 {
				return errors.New("Hedioum requires 1..16 exit SOCKS addresses")
			}
			for id, address := range r.SocksExits {
				if id == "" || validAddr(address, true) != nil {
					return errors.New("invalid Hedioum exit SOCKS address")
				}
			}
			pin, err := hex.DecodeString(r.Fingerprint)
			if err != nil || len(pin) != 32 {
				return errors.New("invalid SHA256 certificate fingerprint")
			}
			remotes[r.ID] = true
		}
		ports := map[string]bool{}
		for _, m := range c.Mappings {
			if err := validAddr(m.Listen, true); err != nil {
				return err
			}
			if ports[m.Listen] || !remotes[m.RemoteID] || m.ExitID == "" {
				return errors.New("duplicate listener or unknown remote/exit")
			}
			ports[m.Listen] = true
		}
	} else {
		return errors.New("role must be foreign or iran")
	}
	return nil
}
func validToken(token string) bool {
	return len(token) == 20 || (len(token) >= 32 && len(token) <= 256)
}
func PinnedTLS(pin string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, // Exact certificate pin replaces PKI verification.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("missing peer certificate")
			}
			cert := cs.PeerCertificates[0]
			hash := sha256.Sum256(cert.Raw)
			if !strings.EqualFold(hex.EncodeToString(hash[:]), pin) {
				return errors.New("certificate fingerprint mismatch")
			}
			now := time.Now()
			if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				return errors.New("peer certificate is expired or not yet valid")
			}
			return nil
		},
	}
}
func GenerateCertificate(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	certPath, keyPath := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	for _, p := range []string{certPath, keyPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			return fmt.Errorf("refusing to overwrite %s", p)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	template := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "PoolBridge"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"poolbridge"}}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600); err != nil {
		return err
	}
	return os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
}
