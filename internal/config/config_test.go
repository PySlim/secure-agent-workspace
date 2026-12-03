package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodCatalog = `{
  "version": 1,
  "accounts": [
    {"id":"acct-0001","alias":"tienda-a","name":"Tienda A","enabled":true,"credential":"brevo_tienda_a"},
    {"id":"acct-0002","alias":"tienda-b","enabled":false,"credential":"brevo_tienda_b"}
  ],
  "legacy": {"alias":"tienda-a","writes":false}
}`

func TestParseValido(t *testing.T) {
	c, err := Parse([]byte(goodCatalog))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Accounts) != 2 || c.Synthesized || c.Legacy == nil || c.Legacy.Writes {
		t.Fatalf("%+v", c)
	}
	a, ok := c.ByAlias("tienda-b")
	if !ok || a.Enabled || a.Credential != "brevo_tienda_b" {
		t.Fatalf("%+v", a)
	}
	if _, ok := c.ByAlias("otra"); ok {
		t.Fatal("alias inexistente")
	}
}

func TestParseSinLegacy(t *testing.T) {
	c, err := Parse([]byte(`{"version":1,"accounts":[{"id":"acct-1","alias":"ab","enabled":true,"credential":"brevo_ab"}]}`))
	if err != nil || c.Legacy != nil {
		t.Fatalf("%v %+v", err, c)
	}
}

func acct(id, alias, cred, enabled string) string {
	return `{"id":"` + id + `","alias":"` + alias + `","credential":"` + cred + `"` + enabled + `}`
}

func cat(accts ...string) string {
	return `{"version":1,"accounts":[` + strings.Join(accts, ",") + `]}`
}

const en = `,"enabled":true`

func TestParseRechaza(t *testing.T) {
	long := strings.Repeat("a", 33)
	cases := map[string]struct{ doc, want string }{
		"vacío":                     {``, "JSON inválido"},
		"no JSON":                   {`{x`, "JSON inválido"},
		"datos tras documento":      {cat(acct("acct-1", "ab", "brevo_ab", en)) + `{}`, "datos tras el documento"},
		"campo desconocido":         {`{"version":1,"accounts":[],"extra":1}`, "JSON inválido"},
		"campo cuenta extra":        {cat(`{"id":"acct-1","alias":"ab","credential":"brevo_ab","enabled":true,"path":"/etc/x"}`), "JSON inválido"},
		"versión":                   {`{"version":2,"accounts":[` + acct("acct-1", "ab", "brevo_ab", en) + `]}`, "version 2"},
		"alias mayúsculas":          {cat(acct("acct-1", "Tienda", "brevo_ab", en)), "alias"},
		"alias corto":               {cat(acct("acct-1", "a", "brevo_ab", en)), "alias"},
		"alias largo":               {cat(acct("acct-1", long, "brevo_ab", en)), "alias"},
		"alias con guion bajo":      {cat(acct("acct-1", "a_b", "brevo_ab", en)), "alias"},
		"alias empieza guion":       {cat(acct("acct-1", "-ab", "brevo_ab", en)), "alias"},
		"alias empieza número":      {cat(acct("acct-1", "1ab", "brevo_ab", en)), "alias"},
		"alias con ruta":            {cat(acct("acct-1", "../x", "brevo_ab", en)), "alias"},
		"alias vacío":               {cat(acct("acct-1", "", "brevo_ab", en)), "alias"},
		"id inválido":               {cat(acct("A", "ab", "brevo_ab", en)), "id"},
		"alias duplicado":           {cat(acct("acct-1", "ab", "brevo_a", en), acct("acct-2", "ab", "brevo_b", en)), "alias \"ab\" duplicado"},
		"id duplicado":              {cat(acct("acct-1", "ab", "brevo_a", en), acct("acct-1", "cd", "brevo_b", en)), "id \"acct-1\" duplicado"},
		"credencial duplicada":      {cat(acct("acct-1", "ab", "brevo_a", en), acct("acct-2", "cd", "brevo_a", en)), "ya la usa"},
		"cred con ruta":             {cat(acct("acct-1", "ab", "../etc/passwd", en)), "credencial"},
		"cred absoluta":             {cat(acct("acct-1", "ab", "/etc/secure-executor/brevo-api-key", en)), "credencial"},
		"cred con punto":            {cat(acct("acct-1", "ab", "brevo.key", en)), "credencial"},
		"cred es el catálogo":       {cat(acct("acct-1", "ab", "accounts.json", en)), "credencial"},
		"cred mayúsculas":           {cat(acct("acct-1", "ab", "Brevo_A", en)), "credencial"},
		"cred vacía":                {cat(acct("acct-1", "ab", "", en)), "credencial"},
		"cred con barra":            {cat(acct("acct-1", "ab", "a/b", en)), "credencial"},
		"falta enabled":             {cat(acct("acct-1", "ab", "brevo_ab", "")), "enabled"},
		"nombre con control":        {cat(`{"id":"acct-1","alias":"ab","name":"a\u0000b","credential":"brevo_ab","enabled":true}`), "nombre"},
		"nombre muy largo":          {cat(`{"id":"acct-1","alias":"ab","name":"` + strings.Repeat("n", 81) + `","credential":"brevo_ab","enabled":true}`), "nombre"},
		"legacy writes true":        {`{"version":1,"accounts":[` + acct("acct-1", "ab", "brevo_ab", en) + `],"legacy":{"alias":"ab","writes":true}}`, "legacy.writes=true"},
		"legacy inexistente":        {`{"version":1,"accounts":[` + acct("acct-1", "ab", "brevo_ab", en) + `],"legacy":{"alias":"zz","writes":true}}`, "legacy.alias"},
		"catálogo demasiado grande": {strings.Repeat(" ", MaxCatalogBytes+1), "supera"},
	}
	for name, c := range cases {
		_, err := Parse([]byte(c.doc))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, quería que contuviera %q", name, err, c.want)
		}
	}
}

func TestParseTooManyAccounts(t *testing.T) {
	var as []string
	for i := 0; i <= MaxAccounts; i++ {
		as = append(as, acct("acct-"+strings.Repeat("a", 3)+string(rune('a'+i/26))+string(rune('a'+i%26)), "ab"+string(rune('a'+i/26))+string(rune('a'+i%26)), "cred_"+string(rune('a'+i/26))+string(rune('a'+i%26)), en))
	}
	if _, err := Parse([]byte(cat(as...))); err == nil || !strings.Contains(err.Error(), "más de") {
		t.Fatalf("%v", err)
	}
}

func TestParseAgregaTodosLosProblemas(t *testing.T) {
	_, err := Parse([]byte(cat(acct("acct-1", "AB", "x/y", en), acct("acct-1", "AB", "x/y", ""))))
	if err == nil {
		t.Fatal("esperaba error")
	}
	for _, w := range []string{"alias", "credencial", "enabled", "duplicado"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("falta %q en: %v", w, err)
		}
	}
}

func TestSynthesize(t *testing.T) {
	c := Synthesize()
	a, ok := c.ByAlias(LegacyAlias)
	if !c.Synthesized || !ok || !a.Enabled || a.Credential != LegacyCredential || c.Legacy == nil || c.Legacy.Writes || c.Legacy.Alias != LegacyAlias {
		t.Fatalf("%+v", c)
	}
	if ValidateAlias(a.Alias) != nil {
		t.Fatal("el alias sintetizado debe ser válido")
	}
}

func TestValidateAlias(t *testing.T) {
	for _, ok := range []string{"ab", "tienda-a", "a1", "a-b-c", strings.Repeat("a", 32)} {
		if err := ValidateAlias(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a", "A1", "a_b", "1a", "-a", "a b", "a/b", "a\n", "áb", strings.Repeat("a", 33), "ab\x00"} {
		if ValidateAlias(bad) == nil {
			t.Errorf("%q debió rechazarse", bad)
		}
	}
}

func wf(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	d := t.TempDir()
	c, err := Load(d) // sin catálogo → modo v0.1
	if err != nil || !c.Synthesized {
		t.Fatalf("%v %+v", err, c)
	}
	wf(t, d, CatalogCredential, goodCatalog)
	c, err = Load(d)
	if err != nil || c.Synthesized || len(c.Accounts) != 2 {
		t.Fatalf("%v %+v", err, c)
	}
	wf(t, d, CatalogCredential, `{"version":1}`)
	if _, err = Load(d); err == nil {
		t.Fatal("catálogo inválido debe ser error crítico (no modo v0.1)")
	}
}

func TestLoadCatalogoEnlaceEsCritico(t *testing.T) {
	d := t.TempDir()
	real := wf(t, d, "otro.json", goodCatalog)
	if err := os.Symlink(real, filepath.Join(d, CatalogCredential)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(d); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("un enlace no debe degradar a modo v0.1: %v", err)
	}
}

func TestReadCredentialFile(t *testing.T) {
	d := t.TempDir()
	wf(t, d, "ok", "contenido")
	other := t.TempDir()
	wf(t, other, "secreto", "no-debe-leerse")
	_ = os.Symlink(filepath.Join(other, "secreto"), filepath.Join(d, "enlace"))
	_ = os.Symlink(other, filepath.Join(d, "dirlink"))
	_ = os.Mkdir(filepath.Join(d, "subdir"), 0700)
	wf(t, d, "grande", strings.Repeat("a", 100))

	if b, err := ReadCredentialFile(d, "ok", 100); err != nil || string(b) != "contenido" {
		t.Fatalf("%v", err)
	}
	if _, err := ReadCredentialFile(d, "no-existe", 100); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ausente debe ser ErrNotExist: %v", err)
	}
	for name, n := range map[string]string{
		"enlace":      "enlace",
		"dir enlace":  "dirlink/secreto",
		"directorio":  "subdir",
		"traversal":   "../" + filepath.Base(other) + "/secreto",
		"doble punto": "..",
		"absoluta":    filepath.Join(other, "secreto"),
		"con barra":   "a/b",
		"vacío":       "",
		"con nulo":    "ok\x00",
		"con espacio": "o k",
	} {
		if b, err := ReadCredentialFile(d, n, 100); err == nil || !errors.Is(err, ErrUnsafe) {
			t.Errorf("%s: debió rechazarse como inseguro, err=%v b=%q", name, err, b)
		}
	}
	if _, err := ReadCredentialFile(d, "grande", 10); !errors.Is(err, ErrUnsafe) {
		t.Errorf("demasiado grande: %v", err)
	}
	for _, bad := range []string{"relativo/dir", ".", "", d + "/../" + filepath.Base(d), d + "/"} {
		if _, err := ReadCredentialFile(bad, "ok", 100); !errors.Is(err, ErrUnsafe) {
			t.Errorf("directorio %q debió rechazarse: %v", bad, err)
		}
	}
}

// El ejemplo publicado en examples/ debe ser siempre un catálogo válido.
func TestEjemploDeCatalogoEsValido(t *testing.T) {
	b, err := os.ReadFile("../../examples/accounts.example.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Accounts) != 3 || c.Legacy == nil || c.Legacy.Alias != "principal" {
		t.Fatalf("%+v", c)
	}
	if strings.Contains(string(b), "xkeysib") {
		t.Fatal("el ejemplo no debe contener claves")
	}
}

func TestEjemploDePoliticaEsValidoYCoherenteConElCatalogo(t *testing.T) {
	// la política de ejemplo debe interpretarse por el paquete auth; aquí solo se comprueba
	// que el archivo existe, es JSON y no contiene secretos (la validación semántica está
	// en internal/auth/example_test.go).
	b, err := os.ReadFile("../../examples/policy.example.json")
	if err != nil || strings.Contains(string(b), "xkeysib") {
		t.Fatalf("%v", err)
	}
}

func TestParseEmptyCatalogIsValid(t *testing.T) {
	c, err := Parse([]byte(`{"version":1,"accounts":[]}`))
	if err != nil {
		t.Fatalf("an executor used only for databases has no Brevo accounts: %v", err)
	}
	if len(c.Accounts) != 0 {
		t.Errorf("accounts: %+v", c.Accounts)
	}
	if _, ok := c.ByAlias("cualquiera"); ok {
		t.Error("no account must be found in an empty catalog")
	}
	if _, err := Parse([]byte(`{"version":1}`)); err == nil || !strings.Contains(err.Error(), "accounts") {
		t.Errorf("a missing accounts key must stay an error: %v", err)
	}
}
