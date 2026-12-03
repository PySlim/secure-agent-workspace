package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	cfgAccounts = `{"version":1,"accounts":[{"id":"acct-a","alias":"tienda-a","enabled":true,"credential":"brevo_a"}]}`
	cfgPolicyV2 = `{"version":2,"identities":[{"name":"slim","uid":1000,"role":"agent"},{"name":"root","uid":0,"role":"approver"}],
 "grants":[{"identity":"slim","account":"tienda-a","operations":["templates.list"]},{"identity":"root","account":"tienda-a","operations":["operations.approve"]}],
 "connection_grants":[{"identity":"slim","connection":"pg-dev","operations":["db.test","pg.query"]},{"identity":"root","connection":"pg-dev","operations":["operations.approve"]}]}`
	cfgConns = `{"version":1,"connections":[{"id":"conn-0001","alias":"pg-dev","engine":"postgresql","project":"proj","environment":"dev","enabled":true,
 "host":"h1.example.invalid","port":5432,"database":"a","credentials":{"read":{"user":"u_ro","secret":"s-pg-dev-ro"}}}]}`
)

func write(t *testing.T, d, n, c string) string {
	t.Helper()
	p := filepath.Join(d, n)
	if err := os.WriteFile(p, []byte(c), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckConfigConConexionesYPoliticaV2(t *testing.T) {
	d := t.TempDir()
	a, p, c := write(t, d, "accounts.json", cfgAccounts), write(t, d, "policy.json", cfgPolicyV2), write(t, d, "connections.json", cfgConns)
	var out strings.Builder
	if err := checkConfigConns(a, p, c, &out); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"catálogo de conexiones válido, 1 conexión", "alias=pg-dev id=conn-0001 motor=postgresql ambiente=dev habilitada=true escritura=false", "conexión pg-dev: db.test, pg.query", "conexión pg-dev: operations.approve"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("falta %q:\n%s", w, out.String())
		}
	}
	for _, leak := range []string{"h1.example", "u_ro", "s-pg-dev-ro"} {
		if strings.Contains(out.String(), leak) {
			t.Errorf("la salida revela %q", leak)
		}
	}
	// los usos antiguos (2 argumentos) siguen funcionando igual
	var old strings.Builder
	if err := checkConfig(a, "", &old); err != nil || strings.Contains(old.String(), "conexion") {
		t.Fatal(err)
	}
	// política con permisos de conexión sin catálogo: error
	if err := checkConfigConns(a, p, "", &out); err == nil || !strings.Contains(err.Error(), "connections.json") {
		t.Fatalf("%v", err)
	}
	// catálogo inválido
	badc := write(t, d, "bad.json", strings.Replace(cfgConns, `"port":5432`, `"port":0`, 1))
	if err := checkConfigConns(a, p, badc, &out); err == nil {
		t.Fatal("catálogo inválido")
	}
	// alias coincidente con una cuenta
	clash := write(t, d, "clash.json", strings.Replace(cfgConns, `"alias":"pg-dev"`, `"alias":"tienda-a"`, 1))
	if err := checkConfigConns(a, "", clash, &out); err == nil || !strings.Contains(err.Error(), "cuenta Brevo") {
		t.Fatalf("%v", err)
	}
}
