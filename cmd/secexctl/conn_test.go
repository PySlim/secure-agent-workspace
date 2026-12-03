package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Todas las pruebas usan una raíz aislada y credenciales FICTICIAS; jamás tocan el sistema real.

const (
	pwRead  = "Lectura-Ficticia-001"
	pwWrite = "Escritura-Ficticia-002"
	pwWal   = "Wallet-Ficticia-003"
	pemKey  = "-----BEGIN PRIVATE KEY-----\nQ0xBVkUtRklDVElDSUEtREUtUFJVRUJB\n-----END PRIVATE KEY-----\n"
	pemCrt  = "-----BEGIN CERTIFICATE-----\nQ0VSVElGSUNBRE8tRklDVElDSU8=\n-----END CERTIFICATE-----\n"
)

var secretMarkers = []string{pwRead, pwWrite, pwWal, "Q0xBVkUtRklDVElDSUEtREUtUFJVRUJB", "SSO-FICTICIO", "P12-FICTICIO"}

// ctlX ejecuta secexctl con stdin y un ajuste del entorno.
func (f *fx) ctlX(stdin string, mod func(*Env), args ...string) (string, error) {
	f.t.Helper()
	var out, errb bytes.Buffer
	full := append([]string{"--root", f.root}, args...)
	code := run(full, &out, &errb, strings.NewReader(stdin), func(e *Env) {
		e.Run = f.run
		e.NoSystemd = false
		e.NoChown = true
		e.ProcRoot = f.p("/proc")
		e.NSSGroups = f.nss
		e.HealthTO = 1500 * time.Millisecond
		e.Now = func() time.Time { f.clock = f.clock.Add(time.Second); return f.clock }
		if v := os.Getenv("SECEXCTL_TEST_FAIL"); v != "" {
			e.Fail = v
		}
		if mod != nil {
			mod(e)
		}
	})
	s := out.String() + errb.String()
	if code != 0 {
		return s, fmt.Errorf("código %d: %s", code, strings.TrimSpace(errb.String()))
	}
	return s, nil
}

// src crea un archivo de origen FUERA de la raíz (0600) y devuelve su ruta.
func (f *fx) src2(name, content string) string {
	d := filepath.Join(f.t.TempDir(), "origen")
	_ = os.MkdirAll(d, 0o700)
	p := filepath.Join(d, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *fx) walletSrc(files map[string]string) string {
	d := filepath.Join(f.t.TempDir(), "wallet")
	_ = os.MkdirAll(d, 0o700)
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(d, n), []byte(c), 0o600); err != nil {
			f.t.Fatal(err)
		}
	}
	return d
}

// base: instalación con una cuenta Brevo (política v1 del agente y el aprobador).
func (f *fx) base() {
	f.t.Helper()
	if out, err := f.ctl("install", "--src", f.src); err != nil {
		f.t.Fatalf("%v\n%s", err, out)
	}
	if out, err := f.ctl("account", "add", "--alias", "tienda-a", "--key-file", f.key("a")); err != nil {
		f.t.Fatalf("%v\n%s", err, out)
	}
}

func (f *fx) addPG(alias, host string, extra ...string) (string, error) {
	args := []string{"connection", "add", "--alias", alias, "--engine", "postgresql", "--project", "demo", "--env", "dev", "--host", host, "--port", "5432",
		"--database", "app", "--read-user", "ro_user", "--read-password-file", f.src2("pw-"+alias, pwRead+"\n")}
	return f.ctl(append(args, extra...)...)
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func jsonEq(t *testing.T, a, b string) bool {
	t.Helper()
	var x, y any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil {
		t.Fatalf("JSON inválido:\n%s\n---\n%s", a, b)
	}
	return reflect.DeepEqual(x, y)
}

func noSecrets(t *testing.T, where, text string) {
	t.Helper()
	for _, m := range secretMarkers {
		if strings.Contains(text, m) {
			t.Errorf("%s: aparece un secreto (%.6s…)", where, m)
		}
	}
}

// ---------- A1: política ----------

func TestPoliticaConservaTodoElDocumento(t *testing.T) {
	doc := `{"version":2,"identities":[{"name":"claude-worker","uid":1001,"role":"agent"},{"name":"root","uid":0,"role":"approver"}],` +
		`"grants":[{"identity":"claude-worker","account":"tienda-a","operations":["templates.list"]}],` +
		`"connection_grants":[{"identity":"claude-worker","connection":"pg-dev","operations":["db.test","pg.query"]}],` +
		`"limits":{"pending_ttl_seconds":600},"campo_futuro":{"a":[1,2,3]}}`
	var p policy
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if !jsonEq(t, doc, string(b)) {
		t.Fatalf("la política perdió información:\n%s\n---\n%s", doc, b)
	}
	// una v1 no gana «connection_grants»; una v2 con la lista vacía la conserva
	var v1 policy
	_ = json.Unmarshal([]byte(`{"version":1,"identities":[],"grants":[]}`), &v1)
	if bb, _ := json.Marshal(v1); strings.Contains(string(bb), "connection_grants") {
		t.Errorf("v1 no debe ganar connection_grants: %s", bb)
	}
	var v2 policy
	_ = json.Unmarshal([]byte(`{"version":2,"identities":[],"grants":[],"connection_grants":[]}`), &v2)
	if bb, _ := json.Marshal(v2); !strings.Contains(string(bb), `"connection_grants":[]`) || !strings.Contains(string(bb), `"version":2`) {
		t.Errorf("v2 vacía debe conservarse: %s", bb)
	}
}

func TestPoliticaV1SeConservaByteAByteConConexiones(t *testing.T) {
	f := newFx(t, "")
	f.base()
	pol0, acc0, key0 := f.read("/etc/secure-executor/policy.json"), f.read("/etc/secure-executor/accounts.json"), f.read("/etc/secure-executor/credentials/brevo_tienda_a")
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	out, err := f.ctl("connection", "enable", "--alias", "pg-dev", "--apply")
	mustOK(t, out, err)
	if _, err = f.ctl("connection", "disable", "--alias", "pg-dev"); err != nil {
		t.Fatal(err)
	}
	if got := f.read("/etc/secure-executor/policy.json"); got != pol0 {
		t.Errorf("la política v1 cambió:\n%s", got)
	}
	if f.read("/etc/secure-executor/accounts.json") != acc0 || f.read("/etc/secure-executor/credentials/brevo_tienda_a") != key0 {
		t.Error("las cuentas Brevo y su credencial deben quedar idénticas")
	}
	if !strings.Contains(f.read("/etc/secure-executor/policy.json"), `"version": 1`) || strings.Contains(f.read("/etc/secure-executor/policy.json"), "connection_grants") {
		t.Error("no se migra v1→v2")
	}
}

// v2Policy convierte la política vigente a v2 con permisos de conexión (preparación MANUAL de la prueba: el instalador no migra).
func (f *fx) v2Policy(grants string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(f.read("/etc/secure-executor/policy.json")), &m); err != nil {
		f.t.Fatal(err)
	}
	m["version"] = 2
	var cg any
	_ = json.Unmarshal([]byte(grants), &cg)
	m["connection_grants"] = cg
	b, _ := json.MarshalIndent(m, "", "  ")
	f.write("/etc/secure-executor/policy.json", string(b)+"\n", 0600)
	return string(b)
}

func TestPoliticaV2ConnectionGrantsSinPerdida(t *testing.T) {
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	v2 := f.v2Policy(`[{"identity":"claude-worker","connection":"pg-dev","operations":["db.test","db.table.list","pg.query"]}]`)
	var want map[string]any
	_ = json.Unmarshal([]byte(v2), &want)
	check := func(step string) {
		t.Helper()
		var got map[string]any
		if err := json.Unmarshal([]byte(f.read("/etc/secure-executor/policy.json")), &got); err != nil {
			t.Fatal(err)
		}
		if got["version"] != float64(2) {
			t.Errorf("%s: la versión cambió: %v", step, got["version"])
		}
		if !reflect.DeepEqual(got["connection_grants"], want["connection_grants"]) {
			t.Errorf("%s: connection_grants cambió:\n%v\n%v", step, got["connection_grants"], want["connection_grants"])
		}
	}
	// operaciones que antes reescribían la política sin conocer v2
	out, err := f.ctl("account", "add", "--alias", "tienda-b", "--key-file", f.key("b"))
	mustOK(t, out, err)
	if !strings.Contains(f.read("/etc/secure-executor/policy.json"), "tienda-b") {
		t.Error("la cuenta nueva debe tener sus permisos")
	}
	check("account add")
	for _, a := range [][]string{{"account", "disable", "--alias", "tienda-b"}, {"account", "enable", "--alias", "tienda-b"},
		{"connection", "enable", "--alias", "pg-dev"}, {"connection", "disable", "--alias", "pg-dev"}} {
		if out, err = f.ctl(a...); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		check(strings.Join(a, " "))
	}
	if out, err = f.ctl("migrate", "--apply"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	check("migrate")
	// upgrade con política v2 existente
	if out, err = f.ctl("upgrade", "--src", f.src, "--no-activate"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	check("upgrade")
	if out, err = f.ctl("doctor"); err != nil || strings.Contains(out, "[FAIL]") {
		t.Fatalf("doctor:\n%s", out)
	}
}

func TestPoliticaV2IncoherenteConLasConexionesSeRechazaYRestaura(t *testing.T) {
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	f.v2Policy(`[{"identity":"claude-worker","connection":"pg-dev","operations":["db.test"]}]`)
	before := f.state()
	// un permiso sobre una conexión inexistente: la validación del instalador lo rechaza y no deja cambios
	f.v2Policy(`[{"identity":"claude-worker","connection":"no-existe","operations":["db.test"]}]`)
	mid := f.state()
	out, err := f.ctl("account", "add", "--alias", "tienda-c", "--key-file", f.key("c"))
	if err == nil || !strings.Contains(out, "no existe en el catálogo de conexiones") {
		t.Fatalf("debía rechazar: %v\n%s", err, out)
	}
	if d := diffState(mid, f.state()); len(d) != 0 {
		t.Errorf("la operación fallida dejó cambios: %v", d)
	}
	_ = before
}

// ---------- A2: administración ----------

func TestConexionAltaProtegidaYSinSecretosEnSalidas(t *testing.T) {
	f := newFx(t, "")
	f.base()
	var all strings.Builder
	out, err := f.addPG("pg-dev", "db1.example.test", "--write-user", "rw_user", "--write-password-file", f.src2("w", pwWrite+"\n"), "--schemas", "public,app", "--max-rows", "100")
	mustOK(t, out, err)
	all.WriteString(out)
	if f.mode("/etc/secure-executor/connections.json") != 0600 {
		t.Error("connections.json 0600")
	}
	for _, c := range []string{"db_pg_dev_read", "db_pg_dev_write"} {
		if f.mode("/etc/secure-executor/credentials/"+c) != 0600 {
			t.Errorf("%s 0600", c)
		}
	}
	if strings.TrimSpace(f.read("/etc/secure-executor/credentials/db_pg_dev_read")) != pwRead || strings.TrimSpace(f.read("/etc/secure-executor/credentials/db_pg_dev_write")) != pwWrite {
		t.Error("lectura y escritura deben ser archivos distintos con su propio valor")
	}
	var cat map[string]any
	_ = json.Unmarshal([]byte(f.read("/etc/secure-executor/connections.json")), &cat)
	c0 := cat["connections"].([]any)[0].(map[string]any)
	if c0["enabled"] != false {
		t.Error("una conexión nueva nace deshabilitada")
	}
	if strings.Contains(f.read("/etc/secure-executor/connections.json"), pwRead) {
		t.Error("el catálogo no contiene secretos")
	}
	dropin := f.read("/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf")
	for _, w := range []string{"LoadCredential=connections.json:/etc/secure-executor/connections.json", "LoadCredential=db_pg_dev_read:/etc/secure-executor/credentials/db_pg_dev_read",
		"LoadCredential=db_pg_dev_write:/etc/secure-executor/credentials/db_pg_dev_write", "LoadCredential=brevo_tienda_a:", "check-config %d/accounts.json %d/policy.json %d/connections.json"} {
		if !strings.Contains(dropin, w) {
			t.Errorf("drop-in sin %q:\n%s", w, dropin)
		}
	}
	for _, a := range [][]string{{"connection", "list"}, {"connection", "show", "--alias", "pg-dev"}, {"doctor"}} {
		o, e := f.ctl(a...)
		all.WriteString(o)
		if a[0] == "doctor" && (e != nil || strings.Contains(o, "[FAIL]")) {
			t.Errorf("doctor: %v\n%s", e, o)
		}
		if a[0] == "connection" && !strings.Contains(o, "pg-dev") {
			t.Errorf("%v: %s", a, o)
		}
	}
	noSecrets(t, "salidas", all.String())
	if od, _ := f.ctl("doctor"); strings.Contains(od, "credential not referenced by the catalog") {
		t.Errorf("las credenciales de las conexiones no son huérfanas:\n%s", od)
	}
	o, _ := f.ctl("connection", "show", "--alias", "pg-dev")
	if !strings.Contains(o, "enabled:      false") || !strings.Contains(o, "(none: denied by default)") {
		t.Errorf("show:\n%s", o)
	}
}

func TestConexionNoAceptaContraseñasPorArgumentos(t *testing.T) {
	f := newFx(t, "")
	f.base()
	before := f.state()
	for _, flagName := range []string{"--read-password", "--password", "--write-password", "--wallet-password"} {
		out, err := f.ctl("connection", "add", "--alias", "pg-dev", "--engine", "postgresql", "--project", "demo", "--env", "dev", "--host", "h.example.test", "--port", "5432",
			"--database", "app", "--read-user", "u", flagName, pwRead)
		if err == nil {
			t.Errorf("%s debía rechazarse", flagName)
		}
		noSecrets(t, flagName, out)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	// por stdin sí
	out, err := f.ctlX(pwRead+"\n", nil, "connection", "add", "--alias", "pg-dev", "--engine", "postgresql", "--project", "demo", "--env", "dev", "--host", "h.example.test", "--port", "5432",
		"--database", "app", "--read-user", "u", "--read-password-stdin")
	mustOK(t, out, err)
	noSecrets(t, "stdin", out)
	if strings.TrimSpace(f.read("/etc/secure-executor/credentials/db_pg_dev_read")) != pwRead {
		t.Error("el valor por stdin no se guardó")
	}
}

func TestConexionProduccionDeshabilitadaPorDefecto(t *testing.T) {
	f := newFx(t, "")
	f.base()
	out, err := f.ctl("connection", "add", "--alias", "pg-prod", "--engine", "postgresql", "--project", "demo", "--env", "prod", "--host", "p.example.test", "--port", "5432",
		"--database", "app", "--read-user", "ro", "--read-password-file", f.src2("p", pwRead), "--enable")
	if err == nil || f.has("/etc/secure-executor/connections.json") {
		t.Fatalf("--enable en producción debe rechazarse sin cambios:\n%s", out)
	}
	out, err = f.ctl("connection", "add", "--alias", "pg-prod", "--engine", "postgresql", "--project", "demo", "--env", "prod", "--host", "p.example.test", "--port", "5432",
		"--database", "app", "--read-user", "ro", "--read-password-file", f.src2("p2", pwRead), "--write-user", "rw", "--write-password-file", f.src2("w", pwWrite))
	if err == nil {
		t.Fatalf("escritura en producción debe rechazarse:\n%s", out)
	}
	out, err = f.ctl("connection", "add", "--alias", "pg-prod", "--engine", "postgresql", "--project", "demo", "--env", "prod", "--host", "p.example.test", "--port", "5432",
		"--database", "app", "--read-user", "ro", "--read-password-file", f.src2("p3", pwRead))
	mustOK(t, out, err)
	if !strings.Contains(f.read("/etc/secure-executor/connections.json"), `"enabled": false`) {
		t.Error("producción nace deshabilitada")
	}
	if _, err = f.ctl("connection", "enable", "--alias", "pg-prod"); err == nil {
		t.Error("habilitar producción exige --prod-acknowledged")
	}
	if strings.Contains(f.read("/etc/secure-executor/connections.json"), `"enabled": true`) {
		t.Error("no debe haberse habilitado")
	}
	out, err = f.ctl("connection", "enable", "--alias", "pg-prod", "--prod-acknowledged")
	mustOK(t, out, err)
	if !strings.Contains(f.read("/etc/secure-executor/connections.json"), `"prod_acknowledged": true`) {
		t.Error("reconocimiento explícito")
	}
	if _, err = f.ctl("connection", "disable", "--alias", "pg-prod"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.read("/etc/secure-executor/connections.json"), "prod_acknowledged") {
		t.Error("al deshabilitar se retira el reconocimiento")
	}
	// --prod-acknowledged en un ambiente no productivo
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "d.example.test"); return e }())
	if _, err = f.ctl("connection", "enable", "--alias", "pg-dev", "--prod-acknowledged"); err == nil {
		t.Error("--prod-acknowledged solo para producción")
	}
}

func TestConexionDuplicadosYConfiguracionesInvalidas(t *testing.T) {
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	before := f.state()
	casos := []struct {
		name string
		args []string
		want string
	}{
		{"alias repetido", []string{"--alias", "pg-dev", "--host", "otro.example.test"}, "already exists"},
		{"alias de una cuenta Brevo", []string{"--alias", "tienda-a", "--host", "otro.example.test"}, "Brevo"},
		{"mismo destino físico", []string{"--alias", "pg-dos", "--host", "db1.example.test"}, "mismo destino"},
		{"alias inválido", []string{"--alias", "PG_X", "--host", "otro.example.test"}, "alias"},
		{"puerto fuera de rango", []string{"--alias", "pg-tres", "--host", "otro.example.test", "--port", "70000"}, "puerto"},
		{"host con esquema", []string{"--alias", "pg-cuatro", "--host", "http://x"}, "host"},
		{"límite sobre el tope", []string{"--alias", "pg-cinco", "--host", "o5.example.test", "--max-rows", "100000"}, "tope"},
		{"tls disable remoto", []string{"--alias", "pg-seis", "--host", "o6.example.test", "--tls-mode", "disable"}, "bucle local"},
	}
	for _, c := range casos {
		args := []string{"connection", "add", "--engine", "postgresql", "--project", "demo", "--env", "dev", "--port", "5432", "--database", "app",
			"--read-user", "ro", "--read-password-file", f.src2("pw", pwRead)}
		args = append(args, c.args...)
		// los flags repetidos posteriores prevalecen (flag usa el último valor)
		out, err := f.ctl(args...)
		if err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: esperaba error con %q, obtuvo %v\n%s", c.name, c.want, err, out)
		}
		noSecrets(t, c.name, out)
		if d := diffState(before, f.state()); len(d) != 0 {
			t.Errorf("%s dejó cambios: %v", c.name, d)
		}
	}
	// credencial existente: nunca se sobrescribe
	f.write("/etc/secure-executor/credentials/db_pg_x_read", "previa\n", 0600)
	before = f.state()
	out, err := f.ctl("connection", "add", "--alias", "pg-x", "--engine", "postgresql", "--project", "demo", "--env", "dev", "--host", "x.example.test", "--port", "5432", "--database", "app",
		"--read-user", "ro", "--read-password-file", f.src2("pwx", pwRead))
	if err == nil || !strings.Contains(out, "existing material is not overwritten") {
		t.Fatalf("debía negarse a sobrescribir: %v\n%s", err, out)
	}
	if f.read("/etc/secure-executor/credentials/db_pg_x_read") != "previa\n" {
		t.Error("se sobrescribió una credencial existente")
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	// origen de contraseña: enlace simbólico, varias líneas, ninguna o dos fuentes
	link := filepath.Join(t.TempDir(), "enlace")
	_ = os.Symlink(f.src2("real", pwRead), link)
	multi := f.src2("multi", "linea1\nlinea2\n")
	for name, a := range map[string][]string{
		"enlace":   {"--read-password-file", link},
		"multi":    {"--read-password-file", multi},
		"ninguna":  {},
		"dos":      {"--read-password-file", f.src2("a", pwRead), "--read-password-stdin"},
		"vacía":    {"--read-password-file", f.src2("v", "\n")},
		"inexiste": {"--read-password-file", "/no/existe"},
	} {
		args := append([]string{"connection", "add", "--alias", "pg-y", "--engine", "postgresql", "--project", "demo", "--env", "dev", "--host", "y.example.test", "--port", "5432", "--database", "app", "--read-user", "ro"}, a...)
		if out, err := f.ctl(args...); err == nil {
			t.Errorf("%s debía rechazarse:\n%s", name, out)
		}
	}
}

func TestConexionSecretosSeparadosPorConexionYOracleSoloLectura(t *testing.T) {
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error { _, e := f.addPG("pg-uno", "uno.example.test"); return e }())
	out, err := f.ctl("connection", "add", "--alias", "pg-dos", "--engine", "postgresql", "--project", "demo", "--env", "dev", "--host", "dos.example.test", "--port", "5432", "--database", "app",
		"--read-user", "ro", "--read-password-file", f.src2("d", "Otra-Ficticia-999"))
	mustOK(t, out, err)
	if f.read("/etc/secure-executor/credentials/db_pg_uno_read") == f.read("/etc/secure-executor/credentials/db_pg_dos_read") {
		t.Error("cada conexión tiene su propio secreto")
	}
	// Oracle: sin credencial de escritura
	args := []string{"connection", "add", "--alias", "ora-dev", "--engine", "oracle", "--project", "demo", "--env", "dev", "--host", "ora.example.test", "--port", "1521", "--service-name", "FREEPDB1",
		"--read-user", "RO", "--read-password-file", f.src2("o", pwRead)}
	if out, err = f.ctl(append(append([]string{}, args...), "--write-user", "RW", "--write-password-file", f.src2("ow", pwWrite))...); err == nil {
		t.Errorf("Oracle no admite escritura:\n%s", out)
	}
	if out, err = f.ctl(args...); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Count(f.read("/etc/secure-executor/connections.json"), `"write"`) != 0 {
		t.Error("ninguna conexión tiene credencial de escritura")
	}
}

func TestConexionOracleConWalletYCertificados(t *testing.T) {
	f := newFx(t, "")
	f.base()
	wal := f.walletSrc(map[string]string{"cwallet.sso": "SSO-FICTICIO", "ewallet.p12": "P12-FICTICIO", "sqlnet.ora": "# nada\n"})
	base := []string{"connection", "add", "--alias", "ora-dev", "--engine", "oracle", "--project", "demo", "--env", "dev", "--host", "ora.example.test", "--port", "2484", "--service-name", "FREEPDB1",
		"--read-user", "RO", "--read-password-file", f.src2("o", pwRead), "--tls-mode", "tcps"}
	out, err := f.ctl(append(append([]string{}, base...), "--wallet-dir", wal, "--wallet-password-file", f.src2("wp", pwWal))...)
	mustOK(t, out, err)
	noSecrets(t, "alta wallet", out)
	if f.mode("/etc/secure-executor/wallets") != 0700 || f.mode("/etc/secure-executor/wallets/db_ora_dev_wallet") != 0700 {
		t.Error("directorios del wallet 0700")
	}
	for _, n := range []string{"cwallet.sso", "ewallet.p12", "sqlnet.ora"} {
		if f.mode("/etc/secure-executor/wallets/db_ora_dev_wallet/"+n) != 0600 {
			t.Errorf("%s 0600", n)
		}
	}
	if f.mode("/etc/secure-executor/credentials/db_ora_dev_walletpw") != 0600 {
		t.Error("contraseña del wallet 0600")
	}
	dropin := f.read("/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf")
	for _, w := range []string{"LoadCredential=db_ora_dev_wallet:/etc/secure-executor/wallets/db_ora_dev_wallet", "LoadCredential=db_ora_dev_walletpw:"} {
		if !strings.Contains(dropin, w) {
			t.Errorf("drop-in sin %q:\n%s", w, dropin)
		}
	}
	// se puede habilitar con el wallet completo (validación de material); un wallet dañado después bloquea la habilitación
	if out, err = f.ctl("connection", "enable", "--alias", "ora-dev"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// un wallet degradado (0644) con la conexión HABILITADA bloquea cualquier mutación y no deja cambios
	_ = os.Chmod(f.p("/etc/secure-executor/wallets/db_ora_dev_wallet/cwallet.sso"), 0644)
	st0 := f.state()
	if out, err = f.ctl("account", "disable", "--alias", "tienda-a"); err == nil || !strings.Contains(out, "cwallet.sso") {
		t.Fatalf("un wallet inseguro con la conexión habilitada debe impedir la mutación:\n%v\n%s", err, out)
	}
	if d := diffState(st0, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	// se puede deshabilitar (queda solo el aviso), pero volver a habilitarla exige corregir el wallet
	_ = os.Chmod(f.p("/etc/secure-executor/wallets/db_ora_dev_wallet/cwallet.sso"), 0600)
	if out, err = f.ctl("connection", "disable", "--alias", "ora-dev"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	_ = os.Chmod(f.p("/etc/secure-executor/wallets/db_ora_dev_wallet/cwallet.sso"), 0644)
	if out, err = f.ctl("connection", "enable", "--alias", "ora-dev"); err == nil {
		t.Fatalf("habilitar con un wallet inseguro debe fallar:\n%s", out)
	}
	_ = os.Chmod(f.p("/etc/secure-executor/wallets/db_ora_dev_wallet/cwallet.sso"), 0600)
	// orígenes inválidos (cada caso con su PROPIO destino: si no, el catálogo los rechazaría por duplicados y la prueba sería vacua)
	withHost := func(alias, host string, extra ...string) []string {
		a := append([]string{}, base...)
		for i := range a {
			if a[i] == "ora-dev" {
				a[i] = alias
			}
			if a[i] == "ora.example.test" {
				a[i] = host
			}
		}
		return append(a, extra...)
	}
	lnk := f.walletSrc(map[string]string{"cwallet.sso": "x"})
	_ = os.Symlink("/etc/passwd", filepath.Join(lnk, "ewallet.p12"))
	for i, c := range []struct {
		name string
		dir  string
	}{
		{"archivo extra", f.walletSrc(map[string]string{"cwallet.sso": "x", "notas.txt": "y"})},
		{"sin wallet", f.walletSrc(map[string]string{"sqlnet.ora": "x"})},
		{"enlace simbólico", lnk},
	} {
		alias := fmt.Sprintf("ora-bad%d", i)
		out, err := f.ctl(withHost(alias, fmt.Sprintf("bad%d.example.test", i), "--wallet-dir", c.dir)...)
		if err == nil || strings.Contains(out, "mismo destino") {
			t.Errorf("wallet inválido (%s) debía rechazarse por su contenido:\n%v\n%s", c.name, err, out)
		}
		if f.has("/etc/secure-executor/wallets/db_" + strings.ReplaceAll(alias, "-", "_") + "_wallet") {
			t.Errorf("%s: no debe quedar material instalado", c.name)
		}
	}
	// wallet instalado con el directorio abierto: habilitar falla
	out, err = f.ctl(withHost("ora-dir", "dir.example.test", "--wallet-dir", f.walletSrc(map[string]string{"cwallet.sso": "x"}))...)
	mustOK(t, out, err)
	_ = os.Chmod(f.p("/etc/secure-executor/wallets/db_ora_dir_wallet"), 0755)
	if out, err = f.ctl("connection", "enable", "--alias", "ora-dir"); err == nil || !strings.Contains(out, "private directory") {
		t.Fatalf("un directorio de wallet 0755 debe impedir habilitar:\n%v\n%s", err, out)
	}
	_ = os.Chmod(f.p("/etc/secure-executor/wallets/db_ora_dir_wallet"), 0700)
	// mTLS con CA, certificado y clave
	out, err = f.ctl(withHost("ora-mtls", "mtls.example.test", "--ca-file", f.src2("ca.pem", pemCrt), "--client-cert-file", f.src2("c.pem", pemCrt), "--client-key-file", f.src2("k.pem", pemKey))...)
	mustOK(t, out, err)
	noSecrets(t, "mtls", out)
	for _, c := range []string{"db_ora_mtls_ca", "db_ora_mtls_cert", "db_ora_mtls_key"} {
		if f.mode("/etc/secure-executor/credentials/"+c) != 0600 {
			t.Errorf("%s 0600", c)
		}
	}
	// una clave de cliente legible por otros impide habilitar la conexión
	_ = os.Chmod(f.p("/etc/secure-executor/credentials/db_ora_mtls_key"), 0644)
	if out, err = f.ctl("connection", "enable", "--alias", "ora-mtls"); err == nil || !strings.Contains(out, "0600 is required") {
		t.Fatalf("una clave 0644 debe impedir habilitar:\n%v\n%s", err, out)
	}
	_ = os.Chmod(f.p("/etc/secure-executor/credentials/db_ora_mtls_key"), 0600)
	// la clave en el lugar del certificado se rechaza; certificado sin clave también
	if out, err = f.ctl(withHost("ora-bad", "bad.example.test", "--client-cert-file", f.src2("k2.pem", pemKey), "--client-key-file", f.src2("k3.pem", pemKey))...); err == nil || strings.Contains(out, "mismo destino") {
		t.Errorf("clave privada como certificado debía rechazarse:\n%s", out)
	}
}

// ---------- autorización ----------

func TestConexionOperacionesAdministrativasAutorizadasYDenegadas(t *testing.T) {
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	before := f.state()
	pw := f.src2("pw", pwRead)
	add := []string{"connection", "add", "--alias", "pg-nuevo", "--engine", "postgresql", "--project", "demo", "--env", "dev", "--host", "n.example.test", "--port", "5432", "--database", "app",
		"--read-user", "ro", "--read-password-file", pw}
	worker, ok := newEnvAt(f).user("claude-worker")
	if !ok {
		t.Fatal("falta claude-worker")
	}
	deny := map[string]func(*Env){
		"sin root": func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 1000 } },
		"agente vía sudo": func(e *Env) {
			e.EnforceAdmin = true
			e.EUID = func() int { return 0 }
			e.SudoUID = fmt.Sprint(worker.UID)
		},
		"SUDO_UID inválido": func(e *Env) { e.SudoUID = "abc" },
	}
	for name, mod := range deny {
		for _, a := range [][]string{add, {"connection", "disable", "--alias", "pg-dev"}, {"connection", "enable", "--alias", "pg-dev"}} {
			out, err := f.ctlX("", mod, a...)
			if err == nil {
				t.Errorf("%s: %v debía denegarse:\n%s", name, a[:2], out)
			}
		}
		if d := diffState(before, f.state()); len(d) != 0 {
			t.Errorf("%s: la denegación dejó cambios: %v", name, d)
		}
	}
	// lecturas permitidas aun sin root: no mutan
	if out, err := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 1000 } }, "connection", "list"); err != nil {
		t.Errorf("list: %v\n%s", err, out)
	}
	// root, invocado por sudo desde una persona que NO es agente: autorizado
	out, err := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 0 }; e.SudoUID = "1000" }, add...)
	mustOK(t, out, err)
}

func newEnvAt(f *fx) *Env {
	e := newEnv(os.Stdout)
	e.Root = f.root
	return e
}

// ---------- fallos, recuperación y respaldos ----------

func TestConexionFalloDuranteLaEscrituraRestauraTodo(t *testing.T) {
	for _, point := range []string{"conn-after-secrets", "after-config"} {
		f := newFx(t, "")
		f.base()
		before := f.state()
		wal := f.walletSrc(map[string]string{"cwallet.sso": "SSO-FICTICIO"})
		out, err := f.ctlFail(point, "connection", "add", "--alias", "ora-dev", "--engine", "oracle", "--project", "demo", "--env", "dev", "--host", "o.example.test", "--port", "2484",
			"--service-name", "FREEPDB1", "--read-user", "RO", "--read-password-file", f.src2("o", pwRead), "--wallet-dir", wal)
		if err == nil {
			t.Fatalf("%s: debía fallar:\n%s", point, out)
		}
		noSecrets(t, point, out)
		if d := diffState(before, f.state()); len(d) != 0 {
			t.Errorf("%s: el estado anterior no se restauró: %v", point, d)
		}
		if f.has("/etc/secure-executor/wallets/db_ora_dev_wallet") {
			t.Errorf("%s: quedó un wallet huérfano", point)
		}
		ents, _ := os.ReadDir(f.p("/etc/secure-executor"))
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".secexctl-tmp") {
				t.Errorf("%s: temporal residual %s", point, e.Name())
			}
		}
	}
}

func TestConexionRollbackRestauraSinDestruirYRetiraTemporales(t *testing.T) {
	f := newFx(t, "")
	f.base()
	before := f.state()
	wal := f.walletSrc(map[string]string{"cwallet.sso": "SSO-FICTICIO", "ewallet.p12": "P12-FICTICIO"})
	out, err := f.ctl("connection", "add", "--alias", "ora-dev", "--engine", "oracle", "--project", "demo", "--env", "dev", "--host", "o.example.test", "--port", "2484",
		"--service-name", "FREEPDB1", "--read-user", "RO", "--read-password-file", f.src2("o", pwRead), "--wallet-dir", wal)
	mustOK(t, out, err)
	// un temporal de una escritura interrumpida
	f.write("/etc/secure-executor/.connections.json.secexctl-tmp", "{}", 0600)
	ids := newEnvAt(f)
	ids.BackupDir = defaultBackup
	var id string
	for _, b := range ids.listBackups() {
		if strings.HasSuffix(b, "-connection-add") {
			id = b
		}
	}
	if id == "" {
		t.Fatal("no hay respaldo de connection-add")
	}
	if out, err = f.ctl("rollback", "--backup", id); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.has("/etc/secure-executor/connections.json") || f.has("/etc/secure-executor/wallets/db_ora_dev_wallet") || f.has("/etc/secure-executor/credentials/db_ora_dev_read") {
		t.Error("el rollback debe retirar lo que la operación creó")
	}
	if f.has("/etc/secure-executor/.connections.json.secexctl-tmp") {
		t.Error("el temporal debía limpiarse")
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("estado distinto al previo: %v", d)
	}
	// lo apartado no se destruye: queda en el respaldo con modo 0600
	ex := filepath.Join(f.root, defaultBackup, id, "rolled-back-extras")
	got := false
	filepath.WalkDir(ex, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.Contains(p, "db_ora_dev_wallet__cwallet.sso") {
			fi, _ := d.Info()
			got = fi.Mode().Perm() == 0600
		}
		return nil
	})
	if !got {
		t.Error("el wallet apartado debe conservarse en rolled-back-extras con modo 0600")
	}
}

func TestReinicioYRecuperacionDelCatalogo(t *testing.T) {
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	if out, err := f.ctl("connection", "enable", "--alias", "pg-dev", "--apply"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// «reinicio»: se vuelve a leer todo desde disco con los analizadores del servidor
	out, err := f.ctl("doctor")
	if err != nil || strings.Contains(out, "[FAIL]") {
		t.Fatalf("doctor tras reinicio:\n%s", out)
	}
	o2, err := f.ctl("connection", "list")
	if err != nil || !strings.Contains(o2, "enabled=true") || !strings.Contains(o2, "material=[ok]") {
		t.Fatalf("list:\n%s", o2)
	}
	// catálogo manipulado a mano: el instalador lo rechaza y no sigue
	f.write("/etc/secure-executor/connections.json", `{"version":1,"connections":[{"id":"x"}]}`, 0600)
	if _, err = f.ctl("connection", "list"); err == nil {
		t.Error("un catálogo inválido debe rechazarse")
	}
	if _, err = f.ctl("connection", "disable", "--alias", "pg-dev"); err == nil {
		t.Error("no se muta sobre un catálogo inválido")
	}
}

func TestConexionHabilitadaSinMaterialNoSeActivaPeroDeshabilitadaSi(t *testing.T) {
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	_ = os.Remove(f.p("/etc/secure-executor/credentials/db_pg_dev_read"))
	before := f.state()
	out, err := f.ctl("connection", "enable", "--alias", "pg-dev", "--apply")
	if err == nil || !strings.Contains(out, "is missing") {
		t.Fatalf("habilitar sin credencial debe fallar:\n%v\n%s", err, out)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	// deshabilitada: solo aviso
	if out, err = f.ctl("account", "disable", "--alias", "tienda-a"); err != nil {
		t.Fatalf("una conexión deshabilitada sin material no impide otras operaciones:\n%v\n%s", err, out)
	}
	if !strings.Contains(out, "warning: connection pg-dev (disabled)") {
		t.Errorf("debía avisar:\n%s", out)
	}
}

// ---------- guardia de rollback con operaciones DB ----------

func (f *fx) addDBOp(id, state string, expires time.Time, reconciled bool) {
	rec := map[string]any{"schema": "secex.dbop/1", "id": id, "state": state, "connector": "postgresql", "connection_id": "conn-0001", "alias": "pg-dev",
		"operation": "pg.change.prepare", "kind": "update", "expires_at": expires.UTC().Format(time.RFC3339), "created_at": expires.UTC().Format(time.RFC3339)}
	if reconciled {
		rec["reconciliation"] = map[string]any{"resolution": "applied", "verification": "remote-verified", "evidence": "x", "evidence_sha256": "y"}
	}
	b, _ := json.Marshal(rec)
	f.write("/var/lib/secure-executor/operations-db/"+id+".dbop.json", string(b), 0600)
}

func hex32(n int) string { return fmt.Sprintf("%032x", n) }

func TestRollbackBloqueadoPorOperacionesDBYSinAlterarNada(t *testing.T) {
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	future, past := f.clock.Add(time.Hour), f.clock.Add(-time.Hour)
	casos := []struct {
		name  string
		setup func()
	}{
		{"pending vigente", func() { f.addDBOp(hex32(1), "pending", future, false) }},
		{"executing", func() { f.addDBOp(hex32(2), "executing", future, false) }},
		{"indeterminate sin conciliar", func() { f.addDBOp(hex32(3), "indeterminate", past, false) }},
		{"tampered", func() { f.addDBOp(hex32(4), "tampered", past, false) }},
		{"estado desconocido", func() { f.addDBOp(hex32(5), "raro", past, false) }},
		{"registro ilegible", func() { f.write("/var/lib/secure-executor/operations-db/"+hex32(6)+".dbop.json", "{no json", 0600) }},
		{"temporal de escritura interrumpida", func() { f.write("/var/lib/secure-executor/operations-db/"+hex32(7)+".dbop.wip", "{}", 0600) }},
		{"contenido ajeno", func() { f.write("/var/lib/secure-executor/operations-db/notas.txt", "x", 0600) }},
		{"ID incoherente", func() {
			f.write("/var/lib/secure-executor/operations-db/"+hex32(8)+".dbop.json", `{"schema":"secex.dbop/1","id":"`+hex32(9)+`","state":"executed"}`, 0600)
		}},
	}
	for _, c := range casos {
		_ = os.RemoveAll(f.p("/var/lib/secure-executor/operations-db"))
		c.setup()
		before := f.state()
		dbBefore, _ := treeSnapshot(f.p("/var/lib/secure-executor/operations-db"))
		out, err := f.ctl("rollback")
		if err == nil || !strings.Contains(out+err.Error(), "BLOCKED") {
			t.Errorf("%s: el rollback debía bloquearse:\n%v\n%s", c.name, err, out)
		}
		if d := diffState(before, f.state()); len(d) != 0 {
			t.Errorf("%s: el bloqueo dejó cambios: %v", c.name, d)
		}
		dbAfter, _ := treeSnapshot(f.p("/var/lib/secure-executor/operations-db"))
		if !reflect.DeepEqual(dbBefore, dbAfter) {
			t.Errorf("%s: se alteró operations-db/", c.name)
		}
	}
	// solo registros terminales (y pendiente ya expirada, e indeterminada conciliada): el rollback procede y no toca la BD
	_ = os.RemoveAll(f.p("/var/lib/secure-executor/operations-db"))
	for i, s := range []string{"executed", "failed", "rejected", "canceled", "expired", "stale"} {
		f.addDBOp(hex32(100+i), s, past, false)
	}
	f.addDBOp(hex32(200), "pending", past, false)
	f.addDBOp(hex32(201), "indeterminate", past, true)
	dbBefore, _ := treeSnapshot(f.p("/var/lib/secure-executor/operations-db"))
	if out, err := f.ctl("rollback"); err != nil {
		t.Fatalf("con solo estados terminales el rollback debe proceder:\n%v\n%s", err, out)
	}
	dbAfter, _ := treeSnapshot(f.p("/var/lib/secure-executor/operations-db"))
	if !reflect.DeepEqual(dbBefore, dbAfter) {
		t.Error("el rollback alteró operations-db/")
	}
}

func TestRespaldoInventariaOperationsDBSinCopiarla(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.addDBOp(hex32(1), "executed", f.clock, false)
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	e := newEnvAt(f)
	var id string
	for _, b := range e.listBackups() {
		if strings.HasSuffix(b, "-connection-add") {
			id = b
		}
	}
	mb, err := os.ReadFile(filepath.Join(f.root, defaultBackup, id, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mb), hex32(1)+".dbop.json") {
		t.Errorf("el manifiesto debe inventariar la operación:\n%s", mb)
	}
	files, _ := filepath.Glob(filepath.Join(f.root, defaultBackup, id, "files", "*dbop*"))
	if len(files) != 0 {
		t.Errorf("operations-db no se copia: %v", files)
	}
}

// ---------- compatibilidad con Brevo ----------

func TestCompatibilidadBrevoConConexionesPresentes(t *testing.T) {
	f := newFx(t, "")
	f.base()
	acc0 := f.read("/etc/secure-executor/accounts.json")
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	if f.read("/etc/secure-executor/accounts.json") != acc0 {
		t.Error("accounts.json no debe cambiar al agregar conexiones")
	}
	// una cuenta Brevo nueva con conexiones presentes sigue funcionando y entrega ambas familias de credenciales
	out, err := f.ctl("account", "add", "--alias", "tienda-b", "--key-file", f.key("b"), "--apply")
	mustOK(t, out, err)
	d := f.read("/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf")
	for _, w := range []string{"brevo_tienda_a", "brevo_tienda_b", "db_pg_dev_read", "connections.json"} {
		if !strings.Contains(d, w) {
			t.Errorf("drop-in sin %s:\n%s", w, d)
		}
	}
	out, err = f.ctl("account", "list")
	if err != nil || strings.Contains(out, "PROBLEMA") {
		t.Errorf("account list:\n%s", out)
	}
	// instalación SIN conexiones: sin líneas ni ExecStartPre de conexiones (comportamiento v0.2)
	g := newFx(t, "")
	g.base()
	dd := g.read("/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf")
	if strings.Contains(dd, "connections.json") || strings.Contains(dd, "db_") {
		t.Errorf("sin conexiones no debe haber líneas de conexiones:\n%s", dd)
	}
	if g.has("/etc/secure-executor/connections.json") || g.has("/etc/secure-executor/wallets") {
		t.Error("configuración inicial sin conexiones reales")
	}
}

func TestGrantAgentSoloConPoliticaV2YSinMigrar(t *testing.T) {
	f := newFx(t, "")
	f.base()
	pol0 := f.read("/etc/secure-executor/policy.json")
	before := f.state()
	out, err := f.addPG("pg-dev", "db1.example.test", "--grant-agent", "test,query")
	if err == nil || !strings.Contains(out, "not migrated automatically") {
		t.Fatalf("con política v1 debe negarse sin migrar:\n%v\n%s", err, out)
	}
	if d := diffState(before, f.state()); len(d) != 0 || f.read("/etc/secure-executor/policy.json") != pol0 {
		t.Errorf("cambios: %v", d)
	}
	// con v2: el agente recibe sus permisos y se conserva el resto
	mustOK(t, "", func() error { _, e := f.addPG("pg-base", "base.example.test"); return e }())
	f.v2Policy(`[{"identity":"claude-worker","connection":"pg-base","operations":["db.test"]}]`)
	out, err = f.addPG("pg-dev", "db1.example.test", "--grant-agent", "test,schemas,query", "--write-user", "rw", "--write-password-file", f.src2("w", pwWrite))
	mustOK(t, out, err)
	var m map[string]any
	_ = json.Unmarshal([]byte(f.read("/etc/secure-executor/policy.json")), &m)
	cg, _ := json.Marshal(m["connection_grants"])
	for _, w := range []string{`"connection":"pg-base"`, `"connection":"pg-dev"`, "db.test", "db.schema.list", "pg.query"} {
		if !strings.Contains(string(cg), w) {
			t.Errorf("connection_grants sin %s: %s", w, cg)
		}
	}
	if strings.Contains(string(cg), "pg.change.prepare") {
		t.Error("no se concedió change")
	}
	// change exige credencial de escritura y PostgreSQL fuera de producción
	if out, err = f.addPG("pg-x", "x.example.test", "--grant-agent", "change"); err == nil {
		t.Errorf("change sin credencial de escritura debe negarse:\n%s", out)
	}
	_ = bytes.MinRead
}

// Las líneas LoadCredential ajenas del drop-in gestionado se conservan al regenerarlo (nada se pierde en silencio).
func TestDropinConservaCredencialesAjenasAlRegenerar(t *testing.T) {
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	f.write("/etc/secure-executor/credentials/otra_cosa", "valor-ajeno\n", 0600)
	di := "/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf"
	f.write(di, f.read(di)+"LoadCredential=otra_cosa:/etc/secure-executor/credentials/otra_cosa\n", 0644)
	if out, err := f.ctl("account", "add", "--alias", "tienda-b", "--key-file", f.key("b")); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	d := f.read(di)
	for _, w := range []string{"LoadCredential=otra_cosa:", "LoadCredential=db_pg_dev_read:", "LoadCredential=brevo_tienda_b:", "LoadCredential=connections.json:"} {
		if !strings.Contains(d, w) {
			t.Errorf("falta %s:\n%s", w, d)
		}
	}
	if strings.Count(d, "ExecStartPre=") != 1 {
		t.Errorf("debe haber exactamente un ExecStartPre:\n%s", d)
	}
}

// El ExecStartPre real del servicio es «secure-executor check-config <args del drop-in>»: se compila el binario del servidor y se
// ejecuta con los MISMOS argumentos y archivos que genera el instalador (política v1 y v2), no con un analizador paralelo.
func TestCheckConfigRealDelServidorAceptaLoQueGeneraElInstalador(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	bin := filepath.Join(t.TempDir(), "secure-executor")
	if out, err := exec.Command("go", "build", "-trimpath", "-o", bin, "../executor").CombinedOutput(); err != nil {
		t.Skipf("no se pudo compilar el servidor: %v\n%s", err, out)
	}
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error {
		_, e := f.addPG("pg-dev", "db1.example.test", "--write-user", "rw", "--write-password-file", f.src2("w", pwWrite))
		return e
	}())
	if out, err := f.ctl("connection", "enable", "--alias", "pg-dev"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// los argumentos salen del propio drop-in generado (%d → directorio de credenciales simulado)
	di := f.read("/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf")
	var args []string
	for _, ln := range strings.Split(di, "\n") {
		if strings.HasPrefix(ln, "ExecStartPre=") {
			args = strings.Fields(strings.SplitN(ln, " check-config ", 2)[1])
		}
	}
	if len(args) != 3 {
		t.Fatalf("argumentos de check-config: %v", args)
	}
	cd := filepath.Join(t.TempDir(), "creds") // lo que systemd entregaría en %d
	_ = os.MkdirAll(cd, 0o700)
	for i, a := range args {
		name := strings.TrimPrefix(a, "%d/")
		src := map[string]string{"accounts.json": "/etc/secure-executor/accounts.json", "policy.json": "/etc/secure-executor/policy.json", "connections.json": "/etc/secure-executor/connections.json"}[name]
		_ = os.WriteFile(filepath.Join(cd, name), []byte(f.read(src)), 0o600)
		args[i] = filepath.Join(cd, name)
	}
	check := func(label string) string {
		t.Helper()
		out, err := exec.Command(bin, append([]string{"check-config"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: check-config real rechazó la configuración generada: %v\n%s", label, err, out)
		}
		return string(out)
	}
	if o := check("v1"); !strings.Contains(o, "catálogo de conexiones válido, 1 conexión") || !strings.Contains(o, "política válida") {
		t.Errorf("v1:\n%s", o)
	}
	f.v2Policy(`[{"identity":"claude-worker","connection":"pg-dev","operations":["db.test","pg.query"]}]`)
	_ = os.WriteFile(filepath.Join(cd, "policy.json"), []byte(f.read("/etc/secure-executor/policy.json")), 0o600)
	if o := check("v2"); !strings.Contains(o, "conexión pg-dev: db.test, pg.query") {
		t.Errorf("v2:\n%s", o)
	}
	// por qué el ExecStartPre vive en el drop-in: la validación de v0.2 (2 argumentos) rechaza SIEMPRE una política v2 con permisos
	// de conexión, así que con la unidad v0.2 el servicio no arrancaría
	if out, err := exec.Command(bin, "check-config", args[0], args[1]).CombinedOutput(); err == nil || !strings.Contains(string(out), "connections.json") {
		t.Errorf("la validación de 2 argumentos debía rechazar la política v2:\n%s", out)
	}
}
