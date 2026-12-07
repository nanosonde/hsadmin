package main

import (
	"flag"
	"io"
	"testing"
)

func parse(t *testing.T, args ...string) (options, error) {
	t.Helper()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	o, _, err := parseFlags(fs, args)
	return o, err
}

func TestParseFlagsModes(t *testing.T) {
	for _, k := range []string{"HSADMIN_MODE", "HSADMIN_LISTEN", "HSADMIN_CONFIG_DIR", "HSADMIN_POLL", "HSADMIN_TLS_CERT",
		"HSADMIN_TLS_KEY", "HSADMIN_TRUSTED_PROXIES", "HSADMIN_ALLOWED_HOSTS"} {
		t.Setenv(k, "")
	}
	o, err := parse(t)
	if err != nil || o.mode != modeDesktop || o.listen != defaultDesktopListen || o.configDir != "" {
		t.Fatalf("desktop defaults: %+v %v", o, err)
	}
	if _, err := parse(t, "-tls-cert", "c.pem", "-tls-key", "k.pem"); err == nil {
		t.Fatal("TLS accepted in desktop mode")
	}

	t.Setenv("HSADMIN_MODE", "server")
	t.Setenv("HSADMIN_POLL", "10s")
	o, err = parse(t)
	if err != nil || o.mode != modeServer || o.listen != defaultServerListen || o.configDir != defaultServerConfig || o.poll.String() != "10s" {
		t.Fatalf("server defaults from env: %+v %v", o, err)
	}
	o, err = parse(t, "-listen", "127.0.0.1:9000", "-config-dir", "/data")
	if err != nil || o.listen != "127.0.0.1:9000" || o.configDir != "/data" {
		t.Fatalf("flags win over defaults: %+v %v", o, err)
	}
	if _, err := parse(t, "-tls-cert", "c.pem"); err == nil {
		t.Fatal("cert without key accepted")
	}
	if _, err := parse(t, "-mode", "kiosk"); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

func TestParsePrefixes(t *testing.T) {
	p, err := parsePrefixes(" 10.0.0.2, 172.17.0.0/16 ,::ffff:192.168.1.1,fd00::/8,")
	if err != nil || len(p) != 4 {
		t.Fatalf("%v %v", p, err)
	}
	if p[0].String() != "10.0.0.2/32" || p[2].String() != "192.168.1.1/32" {
		t.Fatalf("%v", p)
	}
	if _, err := parsePrefixes("10.0.0.0/33"); err == nil {
		t.Fatal("bad prefix accepted")
	}
	if _, err := parsePrefixes("nas.local"); err == nil {
		t.Fatal("host name accepted")
	}
}
