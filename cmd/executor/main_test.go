package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckConfig(t *testing.T) {
	d := t.TempDir()
	good := filepath.Join(d, "accounts.json")
	_ = os.WriteFile(good, []byte(`{"version":1,"accounts":[{"id":"acct-a","alias":"tienda-a","enabled":true,"credential":"brevo_a"}],"legacy":{"alias":"tienda-a","writes":false}}`), 0600)
	var out strings.Builder
	if err := checkConfig(good, "", &out); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"OK", "alias=tienda-a", "alias=tienda-a"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("falta %q: %s", w, out.String())
		}
	}
	bad := filepath.Join(d, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"version":1,"accounts":[{"id":"acct-a","alias":"x","enabled":true,"credential":"../a"}]}`), 0600)
	if err := checkConfig(bad, "", &out); err == nil {
		t.Error("catálogo inválido debe fallar")
	}
	if err := checkConfig(filepath.Join(d, "nada.json"), "", &out); err == nil {
		t.Error("archivo ausente debe fallar")
	}
	link := filepath.Join(d, "link.json")
	_ = os.Symlink(good, link)
	if err := checkConfig(link, "", &out); err == nil {
		t.Error("enlace simbólico debe rechazarse")
	}
}

func TestCheckConfigConPolitica(t *testing.T) {
	d := t.TempDir()
	cat := filepath.Join(d, "accounts.json")
	_ = os.WriteFile(cat, []byte(`{"version":1,"accounts":[{"id":"acct-a","alias":"tienda-a","enabled":true,"credential":"brevo_a"}]}`), 0600)
	pol := filepath.Join(d, "policy.json")
	_ = os.WriteFile(pol, []byte(`{"version":1,"identities":[{"name":"claude-agent","uid":2001,"role":"agent"},{"name":"op-admin","uid":0,"role":"approver"}],
	 "grants":[{"identity":"claude-agent","account":"tienda-a","operations":["templates.list"]},{"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]}]}`), 0600)
	var out strings.Builder
	if err := checkConfig(cat, pol, &out); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"política válida", "claude-agent uid=2001 rol=agent", "tienda-a: templates.list", "aprobadores: true"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("falta %q: %s", w, out.String())
		}
	}
	// permiso a una cuenta que no existe
	_ = os.WriteFile(pol, []byte(`{"version":1,"identities":[{"name":"claude-agent","uid":2001,"role":"agent"}],"grants":[{"identity":"claude-agent","account":"fantasma","operations":["templates.list"]}]}`), 0600)
	if err := checkConfig(cat, pol, &out); err == nil || !strings.Contains(err.Error(), "fantasma") {
		t.Errorf("%v", err)
	}
	// sin política: advierte
	out.Reset()
	_ = checkConfig(cat, "", &out)
	if !strings.Contains(out.String(), "denegará TODO") {
		t.Errorf("%s", out.String())
	}
}
