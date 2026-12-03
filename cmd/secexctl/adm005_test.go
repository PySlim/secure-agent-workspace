package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"example.com/secure-executor/internal/connections"
)

// ADM-005: connection credentials propose-write / apply-write. Raíz aislada, terminal simulado, credenciales FICTICIAS.

const (
	pwWriteNew = "Escritura-Ficticia-002" // = pwWrite (marcador de secretos)
	cWrite     = "/etc/secure-executor/credentials/db_pg_dev_write"
)

func (f *fx) wcPropose(name string, extra ...string) (string, string, error) {
	f.t.Helper()
	out := filepath.Join(f.t.TempDir(), name)
	full := append([]string{"connection", "credentials", "propose-write"}, extra...)
	full = append(full, "--out", out)
	o, err := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 1000 } }, full...) // SIN root
	return out, o, err
}

func wcSha(f *fx, prop string) (*writeCredProposal, string) {
	b, err := os.ReadFile(prop)
	if err != nil {
		f.t.Fatal(err)
	}
	p, sha, err := parseWriteCred(b)
	if err != nil {
		f.t.Fatal(err)
	}
	return p, sha
}

func (f *fx) wcApply(tm *fakeTerm, extra ...string) (string, error) {
	f.t.Helper()
	return f.ctlX("", asRoot(tm), append([]string{"connection", "credentials", "apply-write"}, extra...)...)
}

// wcDo: propone + confirma con la frase correcta + contraseña dos veces.
func (f *fx) wcDo(alias, user string, extra ...string) (string, *fakeTerm) {
	f.t.Helper()
	prop, o, err := f.wcPropose(alias+"-w.json", "--alias", alias, "--write-user", user)
	mustOK(f.t, o, err)
	p, sha := wcSha(f, prop)
	tm := &fakeTerm{answers: []string{p.phrase(sha), pwWriteNew, pwWriteNew}}
	out, err := f.wcApply(tm, append([]string{"--proposal", prop}, extra...)...)
	mustOK(f.t, out, err)
	return out, tm
}

func (f *fx) wcBase() {
	f.t.Helper()
	f.base()
	f.startHealth()
	f.setupConn("pg-dev")
	f.doChange("migrate-v2")
	f.doChange("grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "test,schemas,tables,columns,query")
}

func TestWriteCredFlujoCompleto(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	cat0, pol0 := f.read("/etc/secure-executor/connections.json"), f.read("/etc/secure-executor/policy.json")
	r0 := f.called("systemctl restart")
	dropin0 := f.read("/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf")
	if strings.Contains(dropin0, "db_pg_dev_write") {
		t.Fatal("el drop-in ya tenía la credencial de escritura")
	}

	prop, o, err := f.wcPropose("w.json", "--alias", "pg-dev", "--write-user", "rw_user")
	mustOK(t, o, err)
	raw, _ := os.ReadFile(prop)
	noSecrets(t, "propuesta", string(raw))
	if !strings.Contains(string(raw), `"alias":"pg-dev"`) || !strings.Contains(string(raw), `"write_user":"rw_user"`) {
		t.Errorf("propuesta: %s", raw)
	}
	if fi, _ := os.Stat(prop); fi.Mode().Perm() != 0o600 {
		t.Errorf("modo de la propuesta %o", fi.Mode().Perm())
	}
	p, sha := wcSha(f, prop)
	tm := &fakeTerm{answers: []string{p.phrase(sha), pwWriteNew, pwWriteNew}}
	out, err := f.wcApply(tm, "--proposal", prop)
	mustOK(t, out, err)

	rev := tm.log.String()
	for _, w := range []string{"REVIEW: WRITE CREDENTIAL", "pg-dev (conn-0001)", "PostgreSQL", "dev", "rw_user", "db_pg_dev_write", "does NOT grant", "pg.change", "operations.approve", sha, "(does NOT change)"} {
		if !strings.Contains(rev, w) {
			t.Errorf("revisión sin %q:\n%s", w, rev)
		}
	}
	if got := f.read(cWrite); got != pwWriteNew+"\n" {
		t.Errorf("contenido del secreto nuevo")
	}
	if f.mode(cWrite) != 0o600 {
		t.Errorf("modo %o", f.mode(cWrite))
	}
	// política intacta byte a byte; catálogo: solo credentials.write
	if f.read("/etc/secure-executor/policy.json") != pol0 {
		t.Error("la política cambió")
	}
	cat1 := f.read("/etc/secure-executor/connections.json")
	if err := writeCredPreserves([]byte(cat0), []byte(cat1), "pg-dev", "rw_user", "db_pg_dev_write"); err != nil {
		t.Errorf("catálogo: %v", err)
	}
	cc, err := connections.Parse([]byte(cat1))
	if err != nil {
		t.Fatal(err)
	}
	c := cc.Connections[0]
	if !c.CanWrite() || c.Write.User != "rw_user" || c.Write.Secret != "db_pg_dev_write" || c.Read.User != "ro_user" || c.Enabled || c.ID != "conn-0001" {
		t.Errorf("conexión: %+v", c)
	}
	// LoadCredential
	dropin := f.read("/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf")
	if !strings.Contains(dropin, "LoadCredential=db_pg_dev_write:/etc/secure-executor/credentials/db_pg_dev_write") ||
		!strings.Contains(dropin, "LoadCredential=db_pg_dev_read:") || !strings.Contains(dropin, "LoadCredential=policy.json:") {
		t.Errorf("drop-in:\n%s", dropin)
	}
	if f.called("systemctl restart") != r0 {
		t.Error("se reinició el servicio sin --restart")
	}
	if !strings.Contains(out, "agent operations unchanged") {
		t.Errorf("salida: %s", out)
	}
	// auditoría
	ls := f.auditLines()
	if got := outcomes(ls[len(ls)-2:]); got != "started,applied" {
		t.Errorf("auditoría: %s", got)
	}
	last := ls[len(ls)-1]
	if last["event"] != "connection.credentials.apply-write" || last["write_user"] != "rw_user" || last["alias"] != "pg-dev" || last["proposal_sha256"] != sha {
		t.Errorf("auditoría: %v", last)
	}
	// ausencia de secretos en todo lo observable
	noSecrets(t, "salida", out)
	noSecrets(t, "revisión", rev)
	noSecrets(t, "auditoría", f.auditLog())
	noSecrets(t, "catálogo", cat1)
	noSecrets(t, "drop-in", dropin)
	noSecrets(t, "política", f.read("/etc/secure-executor/policy.json"))
	for _, pr := range tm.prompts {
		noSecrets(t, "prompt", pr)
	}
	// consulta: muestra la credencial de escritura sin secretos; el permiso pg.change sigue ausente
	so, err := f.ctlX("", nil, "connection", "show", "--alias", "pg-dev")
	mustOK(t, so, err)
	if !strings.Contains(so, "write credential: user=rw_user") || strings.Contains(so, "pg.change") {
		t.Errorf("show:\n%s", so)
	}
	noSecrets(t, "show", so)
	// segunda aplicación: ya tiene credencial → se rechaza, nada cambia
	before := f.state()
	if _, err := f.wcApply(&fakeTerm{answers: []string{p.phrase(sha)}}, "--proposal", prop); err == nil || !strings.Contains(err.Error(), "already has a write credential") {
		t.Errorf("reaplicar: %v", err)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("reaplicar cambió: %v", d)
	}
}

func TestWriteCredRestartSoloConLaBandera(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	r0 := f.called("systemctl restart")
	f.wcDo("pg-dev", "rw_user", "--restart")
	if f.called("systemctl restart") != r0+1 {
		t.Errorf("--restart debía reiniciar una vez (antes %d, ahora %d)", r0, f.called("systemctl restart"))
	}
}

func TestWriteCredEnabledSeConserva(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	f.doChange("enable", "--alias", "pg-dev")
	f.wcDo("pg-dev", "rw_user")
	if !strings.Contains(f.read("/etc/secure-executor/connections.json"), `"enabled": true`) {
		t.Error("la conexión habilitada debía seguir habilitada")
	}
}

func TestWriteCredProposeRechazos(t *testing.T) {
	f := newFx(t, "")
	f.base()
	for name, args := range map[string][]string{
		"sin usuario":           {"--alias", "pg-dev"},
		"sin alias":             {"--write-user", "rw"},
		"contraseña por flag":   {"--alias", "pg-dev", "--write-user", "rw", "--write-password", "x"},
		"contraseña por flag 2": {"--alias", "pg-dev", "--write-user", "rw", "--password", "x"},
		"espacio":               {"--alias", "pg-dev", "--write-user", "rw user"},
		"control":               {"--alias", "pg-dev", "--write-user", "rw\nuser"},
		"alias inválido":        {"--alias", "../x", "--write-user", "rw"},
		"largo":                 {"--alias", "pg-dev", "--write-user", strings.Repeat("a", 300)},
		"argumento suelto":      {"--alias", "pg-dev", "--write-user", "rw", "sobrante"},
		"alias con espacio":     {"--alias", "pg dev", "--write-user", "rw"},
	} {
		prop, o, err := f.wcPropose("x.json", args...)
		if err == nil {
			t.Errorf("%s: debía rechazarse\n%s", name, o)
		}
		if _, serr := os.Stat(prop); serr == nil {
			t.Errorf("%s: se escribió la propuesta", name)
		}
	}
	// sin --out
	if _, err := f.ctlX("", nil, "connection", "credentials", "propose-write", "--alias", "pg-dev", "--write-user", "rw"); err == nil {
		t.Error("sin --out debía fallar")
	}
	// no sobrescribe
	prop, _, err := f.wcPropose("a.json", "--alias", "pg-dev", "--write-user", "rw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ctlX("", nil, "connection", "credentials", "propose-write", "--alias", "pg-dev", "--write-user", "rw2", "--out", prop); err == nil {
		t.Error("sobrescribió una propuesta existente")
	}
	// determinista
	p2, _, _ := f.wcPropose("b.json", "--alias", "pg-dev", "--write-user", "rw")
	a, _ := os.ReadFile(prop)
	b, _ := os.ReadFile(p2)
	if string(a) != string(b) {
		t.Error("propuesta no determinista")
	}
	// subórdenes
	for _, args := range [][]string{{"connection", "credentials"}, {"connection", "credentials", "rotate"}, {"connection", "credentials", "apply-write"}} {
		if _, err := f.ctlX("", asRoot(&fakeTerm{}), args...); err == nil {
			t.Errorf("%v debía fallar", args)
		}
	}
	// el simulacro de propose no escribe
	dry := filepath.Join(t.TempDir(), "d.json")
	if o, err := f.ctlX("", nil, "--dry-run", "connection", "credentials", "propose-write", "--alias", "pg-dev", "--write-user", "rw", "--out", dry); err != nil {
		t.Errorf("dry-run propose: %v\n%s", err, o)
	}
	if _, err := os.Stat(dry); err == nil {
		t.Error("dry-run escribió la propuesta")
	}
}

// denegación: nada cambia, no se reinicia, no se piden secretos y se audita.
func (f *fx) wcDenied(name, prop, want string, answers ...string) {
	f.t.Helper()
	before, r0 := f.state(), f.called("systemctl restart")
	tm := &fakeTerm{answers: answers}
	out, err := f.wcApply(tm, "--proposal", prop)
	if err == nil || !strings.Contains(err.Error(), want) {
		f.t.Errorf("%s: se esperaba %q, resultado: %v\n%s", name, want, err, out)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		f.t.Errorf("%s: cambió el estado: %v", name, d)
	}
	if f.called("systemctl restart") != r0 {
		f.t.Errorf("%s: se reinició", name)
	}
	noSecrets(f.t, name, out)
	noSecrets(f.t, name, f.auditLog())
	for _, pr := range tm.prompts {
		if strings.Contains(pr, "Password") {
			f.t.Errorf("%s: se pidió contraseña antes de validar", name)
		}
	}
}

func TestWriteCredDenegaciones(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	// alias inexistente
	pr, _, _ := f.wcPropose("n.json", "--alias", "no-existe", "--write-user", "rw")
	p, sha := wcSha(f, pr)
	f.wcDenied("alias inexistente", pr, "does not exist", p.phrase(sha))
	// mismo usuario que lectura (el servidor lo exige distinto)
	pr, _, _ = f.wcPropose("s.json", "--alias", "pg-dev", "--write-user", "ro_user")
	p, sha = wcSha(f, pr)
	f.wcDenied("mismo usuario", pr, "SAME as the read user", p.phrase(sha))
	// archivo de credencial ya existente
	pr, _, _ = f.wcPropose("e.json", "--alias", "pg-dev", "--write-user", "rw")
	p, sha = wcSha(f, pr)
	f.write(cWrite, "PREEXISTENTE\n", 0600)
	f.wcDenied("archivo existente", pr, "is not overwritten", p.phrase(sha))
	if f.read(cWrite) != "PREEXISTENTE\n" {
		t.Error("se sobrescribió un archivo existente")
	}
	_ = os.Remove(f.p(cWrite))
	// producción (registrada por la vía heredada, deshabilitada)
	out, err := f.ctl("connection", "add", "--alias", "pg-prod", "--engine", "postgresql", "--project", "demo", "--env", "prod", "--host", "db2.example.test", "--port", "5432",
		"--database", "app", "--read-user", "ro_user", "--read-password-file", f.src2("pwp", pwRead+"\n"))
	mustOK(t, out, err)
	pr, _, _ = f.wcPropose("p.json", "--alias", "pg-prod", "--write-user", "rw")
	p, sha = wcSha(f, pr)
	f.wcDenied("producción", pr, "production blocked", p.phrase(sha))
	// Oracle
	op, _, err := f.propose("ora.json", "--alias", "ora-dev", "--engine", "oracle", "--project", "demo", "--env", "dev", "--host", "o.example.test", "--port", "2484", "--service-name", "FREEPDB1", "--read-user", "RO")
	if err != nil {
		t.Fatal(err)
	}
	osha := shaOf(f, op)
	mustOKTerm(t, f, []string{"APPLY ora-dev " + osha[:8], pwRead, pwRead}, "connection", "apply", "--proposal", op)
	pr, _, _ = f.wcPropose("o.json", "--alias", "ora-dev", "--write-user", "rw")
	p, sha = wcSha(f, pr)
	f.wcDenied("oracle", pr, "only PostgreSQL", p.phrase(sha))
	// sin instalación
	g := newFx(t, "")
	g.base()
	gp, _, _ := g.wcPropose("i.json", "--alias", "pg-dev", "--write-user", "rw")
	if _, err := g.wcApply(&fakeTerm{}, "--proposal", gp); err == nil {
		t.Error("sin catálogo debía fallar")
	}
	// sin root
	pr, _, _ = f.wcPropose("r.json", "--alias", "pg-dev", "--write-user", "rw")
	if _, err := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 1000 } }, "connection", "credentials", "apply-write", "--proposal", pr); err == nil || !strings.Contains(err.Error(), "root") {
		t.Errorf("sin root: %v", err)
	}
	// sin terminal
	if _, err := f.ctlX("", asRoot(nil), "connection", "credentials", "apply-write", "--proposal", pr); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Errorf("sin terminal: %v", err)
	}
	// auditoría: las denegaciones quedan registradas
	if !strings.Contains(f.auditLog(), `"outcome":"denied"`) {
		t.Error("las denegaciones no se auditaron")
	}
}

func mustOKTerm(t *testing.T, f *fx, answers []string, args ...string) {
	t.Helper()
	out, err := f.ctlX("", asRoot(&fakeTerm{answers: answers}), args...)
	mustOK(t, out, err)
}

func TestWriteCredAmbientesQAyStagingSiProdNo(t *testing.T) {
	for _, env := range []string{"qa", "staging"} {
		f := newFx(t, "")
		f.base()
		f.startHealth()
		args := []string{"--alias", "pg-x", "--engine", "postgresql", "--project", "demo", "--env", env, "--host", "db1.example.test", "--port", "5432", "--database", "app", "--read-user", "ro_user"}
		op, _, err := f.propose("x.json", args...)
		if err != nil {
			t.Fatal(err)
		}
		mustOKTerm(t, f, []string{"APPLY pg-x " + shaOf(f, op)[:8], pwRead, pwRead}, "connection", "apply", "--proposal", op)
		f.wcDo("pg-x", "rw_user")
		if !strings.Contains(f.read("/etc/secure-executor/connections.json"), `"user": "rw_user"`) {
			t.Errorf("%s: sin credencial de escritura", env)
		}
	}
	// el conjunto admitido es exactamente dev, qa y staging
	if len(writeCredEnvs) != 3 || !writeCredEnvs["dev"] || !writeCredEnvs["qa"] || !writeCredEnvs["staging"] || writeCredEnvs["prod"] {
		t.Errorf("ambientes: %v", writeCredEnvs)
	}
}

func TestWriteCredConfirmacionYContraseñas(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.wcPropose("w.json", "--alias", "pg-dev", "--write-user", "rw_user")
	p, sha := wcSha(f, prop)
	good := p.phrase(sha)
	cases := []struct {
		name    string
		answers []string
		want    string
	}{
		{"frase incorrecta", []string{"si"}, "cancelled"},
		{"frase de otro hash", []string{"APPLY " + kindWriteCred + " pg-dev 00000000"}, "cancelled"},
		{"frase de otro alias", []string{"APPLY " + kindWriteCred + " otro " + sha[:8]}, "cancelled"},
		{"frase de connection apply", []string{"APPLY pg-dev " + sha[:8]}, "cancelled"},
		{"minúsculas", []string{strings.ToLower(good)}, "cancelled"},
		{"EOF", nil, "EOF"},
		{"contraseñas distintas", []string{good, pwWriteNew, pwWriteNew + "x"}, "do not match"},
		{"contraseña vacía", []string{good, "", ""}, "password"},
		{"igual a la de lectura", []string{good, pwRead, pwRead}, "different credentials"},
		{"con control", []string{good, "a\x01b", "a\x01b"}, "password"},
	}
	for _, c := range cases {
		before := f.state()
		tm := &fakeTerm{answers: c.answers}
		out, err := f.wcApply(tm, "--proposal", prop)
		if err == nil || !strings.Contains(err.Error()+out, c.want) {
			t.Errorf("%s: %v\n%s", c.name, err, out)
		}
		if d := diffState(before, f.state()); len(d) != 0 {
			t.Errorf("%s: cambió el estado: %v", c.name, d)
		}
		noSecrets(t, c.name, out)
		noSecrets(t, c.name, f.auditLog())
	}
	if !strings.Contains(f.auditLog(), `"outcome":"cancelled"`) {
		t.Error("las cancelaciones no se auditan")
	}
	// tras todo lo anterior se puede aplicar con normalidad
	f.wcDo("pg-dev", "rw_user")
}

func TestWriteCredPropuestasManipuladas(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.wcPropose("w.json", "--alias", "pg-dev", "--write-user", "rw_user")
	good, _ := os.ReadFile(prop)
	_, sha := wcSha(f, prop)
	other := func(canon string) string { // envoltorio con hash correcto para unos bytes dados
		file, _ := writeEnvelope(writeCredFormat, []byte(canon))
		return string(file)
	}
	c := `{"schema_version":1,"kind":"connection.write-credential","alias":"pg-dev","write_user":"rw_user"}`
	cases := map[string]string{
		"hash alterado":         strings.Replace(string(good), sha[:6], "000000", 1),
		"usuario cambiado":      strings.Replace(string(good), "rw_user", "otro_user", 1),
		"alias cambiado":        strings.Replace(string(good), `"alias":"pg-dev"`, `"alias":"pg-xxx"`, 1),
		"campo desconocido":     other(strings.Replace(c, `"write_user"`, `"password":"x","write_user"`, 1)),
		"campo contraseña":      other(strings.Replace(c, "}", `,"write_password":"x"}`, 1)),
		"no canónica espacios":  other(strings.Replace(c, `","`, `", "`, 1)),
		"no canónica orden":     other(`{"alias":"pg-dev","schema_version":1,"kind":"connection.write-credential","write_user":"rw_user"}`),
		"clave duplicada":       other(strings.Replace(c, `"write_user":"rw_user"`, `"write_user":"rw_user","write_user":"otro"`, 1)),
		"kind distinto":         other(strings.Replace(c, "connection.write-credential", "connection.add", 1)),
		"esquema 2":             other(strings.Replace(c, `"schema_version":1`, `"schema_version":2`, 1)),
		"usuario vacío":         other(strings.Replace(c, `"rw_user"`, `""`, 1)),
		"datos adicionales":     string(good) + `{"x":1}`,
		"formato de conexión":   strings.Replace(string(good), writeCredFormat, proposalFormat, 1),
		"formato de change":     strings.Replace(string(good), writeCredFormat, changeFormat, 1),
		"no es JSON":            "hola",
		"vacío":                 "",
		"envoltorio con extra":  strings.Replace(string(good), `{"format"`, `{"x":1,"format"`, 1),
		"usuario con espacio":   other(strings.Replace(c, `"rw_user"`, `"rw user"`, 1)),
		"propuesta de conexión": other(`{"schema_version":1,"alias":"pg-dev","engine":"postgresql"}`),
		"enorme":                strings.Repeat("a", maxProposalBytes+10),
	}
	for name, content := range cases {
		path := filepath.Join(t.TempDir(), "m.json")
		_ = os.WriteFile(path, []byte(content), 0o600)
		before, r0 := f.state(), f.called("systemctl restart")
		tm := &fakeTerm{answers: []string{"APPLY " + kindWriteCred + " pg-dev " + sha[:8], pwWriteNew, pwWriteNew}}
		out, err := f.wcApply(tm, "--proposal", path)
		if err == nil {
			t.Errorf("%s: se aceptó una propuesta inválida", name)
		}
		if len(tm.prompts) != 0 {
			t.Errorf("%s: se llegó a pedir datos", name)
		}
		if d := diffState(before, f.state()); len(d) != 0 || f.called("systemctl restart") != r0 {
			t.Errorf("%s: cambió el estado: %v", name, d)
		}
		noSecrets(t, name, out)
	}
	// enlace simbólico como archivo de propuesta
	ln := filepath.Join(t.TempDir(), "ln.json")
	_ = os.Symlink(prop, ln)
	if _, err := f.wcApply(&fakeTerm{}, "--proposal", ln); err == nil {
		t.Error("se siguió un enlace simbólico")
	}
	// una propuesta ajena (de connection apply) no se acepta
	cp, _, _ := f.propose("c.json", pgArgs("pg-otro")...)
	if _, err := f.wcApply(&fakeTerm{}, "--proposal", cp); err == nil {
		t.Error("propuesta de connection aceptada")
	}
	// y a la inversa: la de credencial no se acepta en connection apply ni en change apply
	if _, err := f.ctlX("", asRoot(&fakeTerm{}), "connection", "apply", "--proposal", prop); err == nil {
		t.Error("propuesta de credencial aceptada por connection apply")
	}
	if _, err := f.ctlX("", asRoot(&fakeTerm{}), "change", "apply", "--proposal", prop); err == nil {
		t.Error("propuesta de credencial aceptada por change apply")
	}
}

func TestWriteCredFallosDeEscrituraRestauranTodo(t *testing.T) {
	for _, point := range []string{"wcred-after-secret", "after-config"} {
		f := newFx(t, "")
		f.wcBase()
		before := f.state()
		prop, _, _ := f.wcPropose("w.json", "--alias", "pg-dev", "--write-user", "rw_user")
		p, sha := wcSha(f, prop)
		tm := &fakeTerm{answers: []string{p.phrase(sha), pwWriteNew, pwWriteNew}}
		t.Setenv("SECEXCTL_TEST_FAIL", point)
		out, err := f.wcApply(tm, "--proposal", prop)
		os.Unsetenv("SECEXCTL_TEST_FAIL")
		if err == nil {
			t.Fatalf("%s: debía fallar", point)
		}
		if d := diffState(before, f.state()); len(d) != 0 {
			t.Errorf("%s: estado no restaurado: %v", point, d)
		}
		if f.has(cWrite) {
			t.Errorf("%s: quedó el archivo de credencial", point)
		}
		noSecrets(t, point, out)
		noSecrets(t, point, f.auditLog())
		ls := f.auditLines()
		if got := outcomes(ls[len(ls)-2:]); got != "started,failed" {
			t.Errorf("%s: auditoría %s", point, got)
		}
		// y se puede reintentar tras el fallo
		out, err = f.wcApply(&fakeTerm{answers: []string{p.phrase(sha), pwWriteNew, pwWriteNew}}, "--proposal", prop)
		mustOK(t, out, err)
	}
}

func TestWriteCredFalloAlReiniciarRestauraElCatalogo(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	before := f.state()
	f.healthFail = true
	prop, _, _ := f.wcPropose("w.json", "--alias", "pg-dev", "--write-user", "rw_user")
	p, sha := wcSha(f, prop)
	out, err := f.wcApply(&fakeTerm{answers: []string{p.phrase(sha), pwWriteNew, pwWriteNew}}, "--proposal", prop, "--restart")
	if err == nil {
		t.Fatalf("debía fallar (servicio no sano)\n%s", out)
	}
	f.healthFail = false
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("no se revirtió: %v", d)
	}
	noSecrets(t, "salida", out)
}

func TestWriteCredEstadoCambiaDuranteLaRevision(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.wcPropose("w.json", "--alias", "pg-dev", "--write-user", "rw_user")
	p, sha := wcSha(f, prop)
	tm := &fakeTerm{answers: []string{p.phrase(sha), pwWriteNew, pwWriteNew}}
	hook := &lineHookTerm{fakeTerm: tm, onLine: func() { // otro proceso edita el catálogo mientras se revisa
		c := f.read("/etc/secure-executor/connections.json")
		f.write("/etc/secure-executor/connections.json", strings.Replace(c, `"enabled": false`, `"enabled": true`, 1), 0600)
	}}
	_, err := f.ctlX("", func(e *Env) { asRoot(tm)(e); e.OpenTerm = func() (terminal, error) { return hook, nil } }, "connection", "credentials", "apply-write", "--proposal", prop)
	if err == nil || !strings.Contains(err.Error(), "changed during the review") {
		t.Fatalf("debía detectar el cambio: %v", err)
	}
	if f.has(cWrite) || strings.Contains(f.read("/etc/secure-executor/connections.json"), `"write"`) {
		t.Error("se aplicó algo con el estado cambiado")
	}
	if !strings.Contains(f.read("/etc/secure-executor/connections.json"), `"enabled": true`) {
		t.Error("el cambio externo debía conservarse")
	}
	// la política cambiada durante la revisión también se detecta
	g := newFx(t, "")
	g.wcBase()
	prop2, _, _ := g.wcPropose("w.json", "--alias", "pg-dev", "--write-user", "rw_user")
	p2, sha2 := wcSha(g, prop2)
	tm2 := &fakeTerm{answers: []string{p2.phrase(sha2), pwWriteNew, pwWriteNew}}
	hook2 := &lineHookTerm{fakeTerm: tm2, onLine: func() {
		pol := g.read("/etc/secure-executor/policy.json") // cambio válido y mínimo: solo cambian los bytes
		g.write("/etc/secure-executor/policy.json", pol+"\n", 0600)
	}}
	if _, err = g.ctlX("", func(e *Env) { asRoot(tm2)(e); e.OpenTerm = func() (terminal, error) { return hook2, nil } }, "connection", "credentials", "apply-write", "--proposal", prop2); err == nil || !strings.Contains(err.Error(), "changed during the review") {
		t.Errorf("el cambio de política durante la revisión no se detectó: %v", err)
	}
	if g.has(cWrite) {
		t.Error("se creó la credencial con la política cambiada")
	}
}

func TestWriteCredAuditoriaNoDisponibleNoAplicaNada(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.wcPropose("w.json", "--alias", "pg-dev", "--write-user", "rw_user")
	_ = os.Remove(f.p("/var/backups/secure-executor/" + auditFile))
	if err := os.MkdirAll(f.p("/var/backups/secure-executor/"+auditFile), 0o700); err != nil {
		t.Fatal(err)
	}
	before := f.state()
	tm := &fakeTerm{}
	if _, err := f.wcApply(tm, "--proposal", prop); err == nil || !strings.Contains(err.Error(), "audit unavailable") {
		t.Fatalf("debía fallar por auditoría: %v", err)
	}
	if len(tm.prompts) != 0 {
		t.Error("se pidieron datos sin auditoría")
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
}

func TestWriteCredSimulacroNoCambiaNadaNiPideSecretos(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.wcPropose("w.json", "--alias", "pg-dev", "--write-user", "rw_user")
	before := f.state()
	tm := &fakeTerm{}
	out, err := f.ctlX("", asRoot(tm), "--dry-run", "connection", "credentials", "apply-write", "--proposal", prop)
	mustOK(t, out, err)
	if len(tm.prompts) != 0 {
		t.Errorf("el simulacro pidió datos: %v", tm.prompts)
	}
	if !strings.Contains(out, "REVIEW: WRITE CREDENTIAL") || !strings.Contains(out, "nothing was changed") || !strings.Contains(out, "dry run") {
		t.Errorf("salida del simulacro:\n%s", out)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("el simulacro cambió: %v", d)
	}
	noSecrets(t, "salida", out)
	// el simulacro también aplica las denegaciones
	if _, err := f.ctlX("", asRoot(tm), "--dry-run", "connection", "credentials", "apply-write", "--proposal", f.mustProp("o.json", "--alias", "no-existe", "--write-user", "rw")); err == nil {
		t.Error("el simulacro no aplicó la denegación")
	}
}

func (f *fx) mustProp(name string, args ...string) string {
	f.t.Helper()
	p, o, err := f.wcPropose(name, args...)
	mustOK(f.t, o, err)
	return p
}

func TestWriteCredUnaSeñalDuranteLaEscrituraNoDejaEstadoAMedias(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.wcPropose("w.json", "--alias", "pg-dev", "--write-user", "rw_user")
	p, sha := wcSha(f, prop)
	tm := &fakeTerm{answers: []string{p.phrase(sha), pwWriteNew, pwWriteNew}}
	sent := false
	mod := func(e *Env) {
		asRoot(tm)(e)
		inner := e.Run
		e.Run = func(name string, args ...string) (string, error) {
			if !sent && name == "systemctl" {
				sent = true
				_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
				time.Sleep(50 * time.Millisecond)
			}
			return inner(name, args...)
		}
	}
	out, err := f.ctlX("", mod, "connection", "credentials", "apply-write", "--proposal", prop, "--restart")
	if !sent {
		t.Fatal("no se envió la señal")
	}
	mustOK(t, out, err)
	if !strings.Contains(out, "a signal") || !f.has(cWrite) {
		t.Errorf("la operación debía terminar:\n%s", out)
	}
}

func TestWriteCredCompatibilidadConADM002YADM003(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	f.wcDo("pg-dev", "rw_user")
	// el flujo ADM-003 sigue funcionando sobre la conexión con credencial de escritura: conceder cambio (con aprobador) y habilitar
	f.doChange("grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "change")
	pol := f.read("/etc/secure-executor/policy.json")
	if !strings.Contains(pol, "pg.change") {
		t.Errorf("grant change tras la credencial: %s", pol)
	}
	f.doChange("enable", "--alias", "pg-dev")
	// y revertir
	f.doChange("disable", "--alias", "pg-dev")
	// una conexión nueva por ADM-002 con usuario de escritura propio sigue admitiéndose
	f.setupConn("pg-dos", "--database", "otra", "--write-user", "rw2")
	if !f.has("/etc/secure-executor/credentials/db_pg_dos_write") {
		t.Error("ADM-002 con credencial de escritura")
	}
	// y una conexión con credencial de escritura no admite esta orden
	pr, _, _ := f.wcPropose("d.json", "--alias", "pg-dos", "--write-user", "rw3")
	p, sha := wcSha(f, pr)
	f.wcDenied("ya tiene escritura", pr, "already has a write credential", p.phrase(sha))
}

func TestWriteCredDaemonCargaElMaterialYExigeUsuariosDistintos(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	f.wcDo("pg-dev", "rw_user")
	e := newEnv(os.Stdout)
	e.Root = f.root
	cc, err := e.loadConns() // el MISMO analizador que usa el servidor
	if err != nil {
		t.Fatal(err)
	}
	if probs := e.connProblems(cc.Connections[0]); len(probs) != 0 {
		t.Errorf("material de la conexión: %v", probs)
	}
	names := map[string]bool{}
	for _, l := range e.connCredLines(cc) {
		names[l.Name] = true
	}
	for _, n := range []string{"connections.json", "db_pg_dev_read", "db_pg_dev_write"} {
		if !names[n] {
			t.Errorf("LoadCredential sin %s: %v", n, names)
		}
	}
	// el servidor rechaza usuarios de lectura y escritura iguales: por eso esta orden también lo rechaza
	bad := strings.Replace(f.read("/etc/secure-executor/connections.json"), `"user": "rw_user"`, `"user": "ro_user"`, 1)
	if _, err := connections.Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "distintos") {
		t.Errorf("el analizador del servidor debía exigir usuarios distintos: %v", err)
	}
}

func TestWriteCredPreservesDirecto(t *testing.T) {
	old := `{"version":1,"connections":[{"id":"c1","alias":"a","credentials":{"read":{"user":"r","secret":"s"}},"limits":{"max_rows":5}},{"id":"c2","alias":"b","credentials":{"read":{"user":"r2","secret":"s2"}}}],"x":1}`
	good := `{"version":1,"connections":[{"id":"c1","alias":"a","credentials":{"read":{"user":"r","secret":"s"},"write":{"user":"w","secret":"ref"}},"limits":{"max_rows":5}},{"id":"c2","alias":"b","credentials":{"read":{"user":"r2","secret":"s2"}}}],"x":1}`
	if err := writeCredPreserves([]byte(old), []byte(good), "a", "w", "ref"); err != nil {
		t.Fatalf("caso válido: %v", err)
	}
	for name, nw := range map[string]string{
		"otro límite":        strings.Replace(good, `"max_rows":5`, `"max_rows":6`, 1),
		"otra conexión":      strings.Replace(good, `"r2"`, `"r3"`, 1),
		"conexión añadida":   strings.Replace(good, `],"x":1`, `,{"id":"c3","alias":"c"}],"x":1`, 1),
		"conexión eliminada": strings.Replace(good, `,{"id":"c2","alias":"b","credentials":{"read":{"user":"r2","secret":"s2"}}}`, ``, 1),
		"usuario distinto":   strings.Replace(good, `"user":"w"`, `"user":"z"`, 1),
		"secreto distinto":   strings.Replace(good, `"ref"`, `"otra"`, 1),
		"cambia la lectura":  strings.Replace(good, `"secret":"s"`, `"secret":"t"`, 1),
		"campo extra":        strings.Replace(good, `"x":1`, `"x":2`, 1),
		"write con extra":    strings.Replace(good, `"secret":"ref"`, `"secret":"ref","extra":1`, 1),
		"sin write":          old,
		"habilita":           strings.Replace(good, `"alias":"a"`, `"alias":"a","enabled":true`, 1),
	} {
		if err := writeCredPreserves([]byte(old), []byte(nw), "a", "w", "ref"); err == nil {
			t.Errorf("%s: debía rechazarse", name)
		}
	}
	if err := writeCredPreserves([]byte(old), []byte(good), "zzz", "w", "ref"); err == nil {
		t.Error("alias ausente debía rechazarse")
	}
}

func TestWriteCredValidateDirecto(t *testing.T) {
	ok := writeCredProposal{SchemaVersion: 1, Kind: kindWriteCred, Alias: "pg-dev", WriteUser: "rw"}
	if err := ok.validate(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*writeCredProposal){
		"schema": func(p *writeCredProposal) { p.SchemaVersion = 2 },
		"kind":   func(p *writeCredProposal) { p.Kind = "x" },
		"alias":  func(p *writeCredProposal) { p.Alias = "" },
		"user":   func(p *writeCredProposal) { p.WriteUser = "" },
		"tab":    func(p *writeCredProposal) { p.WriteUser = "a\tb" },
	} {
		p := ok
		mod(&p)
		if err := p.validate(); err == nil {
			t.Errorf("%s debía rechazarse", name)
		}
	}
	b, _ := json.Marshal(ok)
	if want := `{"schema_version":1,"kind":"connection.write-credential","alias":"pg-dev","write_user":"rw"}`; string(b) != want {
		t.Errorf("forma canónica: %s", b)
	}
	if got := ok.phrase(strings.Repeat("a", 64)); got != fmt.Sprintf("APPLY %s pg-dev aaaaaaaa", kindWriteCred) {
		t.Error(got)
	}
}

func TestWriteCredPermisosYSinSecretosEnRespaldos(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	f.wcDo("pg-dev", "rw_user")
	for _, p := range []string{cWrite, "/etc/secure-executor/connections.json"} {
		if f.mode(p) != 0o600 {
			t.Errorf("%s modo %o", p, f.mode(p))
		}
	}
	// el respaldo previo a la operación NO contiene la credencial nueva y ningún respaldo está abierto a otros
	var bk string
	for _, b := range f.listBackups() {
		if strings.HasSuffix(b, "write-credential") {
			bk = b
		}
	}
	if bk == "" {
		t.Fatal("no hay respaldo de la operación")
	}
	filepath.Walk(f.p("/var/backups/secure-executor/"+bk), func(path string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("respaldo abierto: %s %o", path, fi.Mode().Perm())
		}
		if err == nil && fi.Mode().IsRegular() {
			b, _ := os.ReadFile(path)
			if strings.Contains(string(b), pwWriteNew) {
				t.Errorf("el respaldo previo contiene la credencial nueva: %s", path)
			}
		}
		return nil
	})
}

// Terminal REAL (pty): la contraseña no se muestra, la frase se ve y todo el flujo termina.
func TestWriteCredConTerminalRealSinEco(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.wcPropose("w.json", "--alias", "pg-dev", "--write-user", "rw_user")
	p, sha := wcSha(f, prop)
	m, slave := openPTY(t)
	type res struct {
		out string
		err error
	}
	done := make(chan res, 1)
	go func() {
		o, err := f.ctlX("", func(e *Env) {
			e.EnforceAdmin, e.EUID, e.SudoUID, e.TTYPath = true, func() int { return 0 }, "1000", slave
		}, "connection", "credentials", "apply-write", "--proposal", prop)
		done <- res{o, err}
	}()
	var shown strings.Builder
	var mu sync.Mutex
	rd := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := m.Read(buf)
			mu.Lock()
			shown.Write(buf[:n])
			mu.Unlock()
			if err != nil {
				close(rd)
				return
			}
		}
	}()
	time.Sleep(400 * time.Millisecond)
	for _, line := range []string{p.phrase(sha), pwWriteNew, pwWriteNew} {
		_, _ = m.WriteString(line + "\n")
		time.Sleep(250 * time.Millisecond)
	}
	select {
	case r := <-done:
		mustOK(t, r.out, r.err)
	case <-time.After(10 * time.Second):
		t.Fatal("no terminó")
	}
	_ = m.Close()
	<-rd
	mu.Lock()
	seen := shown.String()
	mu.Unlock()
	if !f.has(cWrite) {
		t.Error("no se creó la credencial")
	}
	if got := strings.Count(seen, pwWriteNew); got != 0 {
		t.Errorf("la contraseña apareció %d veces en el terminal", got)
	}
	if !strings.Contains(seen, p.phrase(sha)) {
		t.Error("la frase de confirmación debía verse (eco normal)")
	}
}

// Otra conexión que ya referencia el nombre de credencial que se iba a crear: se rechaza con mensaje propio (antes del analizador).
func TestWriteCredColisionDeReferencia(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	f.setupConn("pg-dos", "--database", "otra")
	cat := f.read("/etc/secure-executor/connections.json")
	f.write("/etc/secure-executor/connections.json", strings.Replace(cat, `"secret": "db_pg_dos_read"`, `"secret": "db_pg_dev_write"`, 1), 0600)
	pr, _, _ := f.wcPropose("c.json", "--alias", "pg-dev", "--write-user", "rw")
	p, sha := wcSha(f, pr)
	f.wcDenied("colisión", pr, "is already referenced by connection", p.phrase(sha))
}
