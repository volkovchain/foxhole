package xmpp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// genCertPEM генерирует самоподписанный сертификат и возвращает его в PEM.
func genCertPEM(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "foxhole-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestTLSConfigFromCAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, genCertPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := TLSConfigFromCAFile(path)
	if err != nil {
		t.Fatalf("TLSConfigFromCAFile: %v", err)
	}
	if cfg == nil || cfg.RootCAs == nil {
		t.Fatal("ожидался непустой tls.Config с RootCAs")
	}
}

func TestTLSConfigFromCAFileMissing(t *testing.T) {
	if _, err := TLSConfigFromCAFile(filepath.Join(t.TempDir(), "нет-файла.crt")); err == nil {
		t.Fatal("ожидалась ошибка для отсутствующего файла")
	}
}

func TestTLSConfigFromCAFileInvalid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "garbage.crt")
	if err := os.WriteFile(path, []byte("это не сертификат"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := TLSConfigFromCAFile(path); err == nil {
		t.Fatal("ожидалась ошибка для невалидного PEM")
	}
}
