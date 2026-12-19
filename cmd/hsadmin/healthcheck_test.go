package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// selfSigned writes a self-signed certificate for dnsName and its key to dir.
func selfSigned(t *testing.T, dir, dnsName string) (certFile, keyFile string, cert tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	certFile = filepath.Join(dir, dnsName+".crt")
	keyFile = filepath.Join(dir, dnsName+".key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, cert
}

func pingServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"app":"hsadmin"}`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestHealthcheckTLS(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"nas.example", "*.example.net"} {
		certFile, keyFile, cert := selfSigned(t, dir, name)
		port := pingServer(t, cert)
		args := []string{"-mode", "server", "-listen", "0.0.0.0:" + port, "-tls-cert", certFile, "-tls-key", keyFile}
		if err := healthcheck(args); err != nil {
			t.Errorf("%s: healthcheck with the server's own certificate: %v", name, err)
		}
	}

	// A server presenting another certificate than the configured one fails.
	certFile, keyFile, _ := selfSigned(t, dir, "configured.example")
	_, _, other := selfSigned(t, dir, "other.example")
	port := pingServer(t, other)
	args := []string{"-mode", "server", "-listen", "0.0.0.0:" + port, "-tls-cert", certFile, "-tls-key", keyFile}
	if err := healthcheck(args); err == nil {
		t.Error("healthcheck accepted a certificate other than the configured one")
	}
}
