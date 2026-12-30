// Package tlsutil erzeugt das erste, selbstsignierte Zertifikat für das Panel.
// Let's Encrypt für das Panel folgt im SSL-Sprint.
package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// EnsureSelfSigned legt Zertifikat und Schlüssel an, falls sie fehlen.
// Der Schlüssel bekommt die Rechte 0640, damit die Gruppe hserv ihn lesen kann.
func EnsureSelfSigned(certPath, keyPath, hostname string, gid int) (created bool, err error) {
	if _, err := os.Stat(certPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil {
			return false, nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return false, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return false, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hostname, Organization: []string{"hAI.SERV"}},
		DNSNames:              []string{hostname},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return false, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
		return false, err
	}
	if err := writePEM(keyPath, "EC PRIVATE KEY", kder, 0o640, gid); err != nil {
		return false, err
	}
	if err := writePEM(certPath, "CERTIFICATE", der, 0o644, gid); err != nil {
		return false, err
	}
	return true, nil
}

func writePEM(path, typ string, der []byte, perm os.FileMode, gid int) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: typ, Bytes: der}); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if gid >= 0 {
		if err := os.Chown(tmp, 0, gid); err != nil {
			return err
		}
	}
	return os.Rename(tmp, path)
}

// ServerConfig liefert eine strenge TLS-Konfiguration (mind. TLS 1.2, nur AEAD-Suiten).
func ServerConfig(certPath, keyPath string) (*tls.Config, error) {
	var certs []tls.Certificate
	if certPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: certs,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		},
	}, nil
}

// Reloading liefert Zertifikate dynamisch: zuerst das ACME-Zertifikat, sonst das
// selbstsignierte. Geänderte Dateien werden ohne Neustart übernommen.
type Reloading struct {
	Primary, PrimaryKey   string
	Fallback, FallbackKey string

	mu    sync.Mutex
	cert  *tls.Certificate
	mtime time.Time
	path  string
	check time.Time
}

func (r *Reloading) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert != nil && time.Since(r.check) < 30*time.Second {
		return r.cert, nil
	}
	r.check = time.Now()
	c, k := r.Primary, r.PrimaryKey
	fi, err := os.Stat(c)
	if err != nil {
		c, k = r.Fallback, r.FallbackKey
		if fi, err = os.Stat(c); err != nil {
			return nil, err
		}
	}
	if r.cert != nil && r.path == c && fi.ModTime().Equal(r.mtime) {
		return r.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(c, k)
	if err != nil {
		if r.cert != nil {
			return r.cert, nil // beim Austausch kurz inkonsistent – altes behalten
		}
		return nil, err
	}
	r.cert, r.mtime, r.path = &cert, fi.ModTime(), c
	return r.cert, nil
}

// Config liefert die strenge TLS-Konfiguration mit dynamischem Zertifikat.
func (r *Reloading) Config() (*tls.Config, error) {
	if _, err := r.get(nil); err != nil {
		return nil, err
	}
	cfg, _ := ServerConfig("", "")
	cfg.Certificates = nil
	cfg.GetCertificate = r.get
	return cfg, nil
}
