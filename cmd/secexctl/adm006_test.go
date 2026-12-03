package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"example.com/secure-executor/internal/connections"
)

// ADM-006: connection credentials propose-read / apply-read. Raíz aislada, terminal simulado, credenciales FICTICIAS.

const (
	pwReadNew = "Lectura-Nueva-Ficticia-004"
	cOldRead  = "/etc/secure-executor/credentials/db_pg_dev_read"
	cNewRead  = "/etc/secure-executor/credentials/db_pg_dev_read_g2"
	cConns    = "/etc/secure-executor/connections.json"
	cPolicy   = "/etc/secure-executor/policy.json"
	cDropin   = "/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf"
)

func init() { secretMarkers = append(secretMarkers, pwReadNew) }

func (f *fx) rcPropose(name string, extra ...string) (string, string, error) {
	f.t.Helper()
	out := filepath.Join(f.t.TempDir(), name)
	full := append([]string{"connection", "credentials", "propose-read"}, extra...)
	full = append(full, "--out", out)
	o, err := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 1000 } }, full...)
	return out, o, err
}

func rcSha(f *fx, prop string) (*readCredProposal, string) {
	b, err := os.ReadFile(prop)
	if err != nil {
		f.t.Fatal(err)
	}
	p, sha, err := parseReadCred(b)
	if err != nil {
		f.t.Fatal(err)
	}
	return p, sha
}

func (f *fx) rcApply(tm *fakeTerm, extra ...string) (string, error) {
	f.t.Helper()
	return f.ctlX("", asRoot(tm), append([]string{"connection", "credentials", "apply-read"}, extra...)...)
}

func (f *fx) rcDo(alias, user string, extra ...string) (string, *fakeTerm) {
	f.t.Helper()
	prop, o, err := f.rcPropose(alias+"-r.json", "--alias", alias, "--read-user", user)
	mustOK(f.t, o, err)
	p, sha := rcSha(f, prop)
	tm := &fakeTerm{answers: []string{p.phrase(sha), pwReadNew, pwReadNew}}
	out, err := f.rcApply(tm, append([]string{"--proposal", prop}, extra...)...)
	mustOK(f.t, out, err)
	return out, tm
}

func (f *fx) rcDenied(name, prop, want string, answers ...string) {
	f.t.Helper()
	before, r0 := f.state(), f.called("systemctl restart")
	tm := &fakeTerm{answers: answers}
	out, err := f.rcApply(tm, "--proposal", prop)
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
		if strings.Contains(pr, "Contraseña") {
			f.t.Errorf("%s: se pidió contraseña antes de validar", name)
		}
	}
}

func readOf(t *testing.T, cat, alias string) connections.Connection {
	t.Helper()
	cc, err := connections.Parse([]byte(cat))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cc.Connections {
		if c.Alias == alias {
			return c
		}
	}
	t.Fatalf("sin %s", alias)
	return connections.Connection{}
}

func TestReadCredFlujoCompleto(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	cat0, pol0 := f.read(cConns), f.read(cPolicy)
	oldPw := f.read(cOldRead)
	r0 := f.called("systemctl restart")
	state0 := f.state()

	prop, o, err := f.rcPropose("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
	mustOK(t, o, err)
	raw, _ := os.ReadFile(prop)
	noSecrets(t, "propuesta", string(raw))
	if !strings.Contains(string(raw), `"alias":"pg-dev"`) || !strings.Contains(string(raw), `"read_user":"ro_nuevo"`) {
		t.Errorf("propuesta: %s", raw)
	}
	if fi, _ := os.Stat(prop); fi.Mode().Perm() != 0o600 {
		t.Errorf("modo de la propuesta %o", fi.Mode().Perm())
	}
	if d := diffState(state0, f.state()); len(d) != 0 {
		t.Errorf("propose cambió el sistema: %v", d)
	}
	p, sha := rcSha(f, prop)
	tm := &fakeTerm{answers: []string{p.phrase(sha), pwReadNew, pwReadNew}}
	out, err := f.rcApply(tm, "--proposal", prop)
	mustOK(t, out, err)

	rev := tm.log.String()
	for _, w := range []string{"REVIEW: READ CREDENTIAL REPLACEMENT", "pg-dev (conn-0001)", "ro_user  →  ro_nuevo", "db_pg_dev_read  →  db_pg_dev_read_g2", "(does NOT change)", "is REMOVED only after validation", "UNCHANGED", sha} {
		if !strings.Contains(rev, w) {
			t.Errorf("revisión sin %q:\n%s", w, rev)
		}
	}
	if f.read(cNewRead) != pwReadNew+"\n" || f.mode(cNewRead) != 0o600 {
		t.Errorf("secreto nuevo: modo %o", f.mode(cNewRead))
	}
	if f.has(cOldRead) {
		t.Error("el material anterior sigue en el directorio de credenciales")
	}
	if f.read(cPolicy) != pol0 {
		t.Error("la política cambió")
	}
	cat1 := f.read(cConns)
	if err := readCredPreserves([]byte(cat0), []byte(cat1), "pg-dev", "ro_nuevo", "db_pg_dev_read_g2"); err != nil {
		t.Errorf("catálogo: %v", err)
	}
	c := readOf(t, cat1, "pg-dev")
	if c.Read.User != "ro_nuevo" || c.Read.Secret != "db_pg_dev_read_g2" || c.Enabled || c.ID != "conn-0001" || c.CanWrite() {
		t.Errorf("conexión: %+v", c)
	}
	// LoadCredential: la referencia nueva entra, la anterior desaparece
	dropin := f.read(cDropin)
	if !strings.Contains(dropin, "LoadCredential=db_pg_dev_read_g2:"+filepath.Dir(cNewRead)+"/db_pg_dev_read_g2") || strings.Contains(dropin, "LoadCredential=db_pg_dev_read:") {
		t.Errorf("drop-in:\n%s", dropin)
	}
	if f.called("systemctl restart") != r0 {
		t.Error("se reinició el servicio sin --restart")
	}
	ls := f.auditLines()
	if got := outcomes(ls[len(ls)-2:]); got != "started,applied" {
		t.Errorf("auditoría: %s", got)
	}
	last := ls[len(ls)-1]
	if last["event"] != "connection.credentials.apply-read" || last["read_user"] != "ro_nuevo" || last["previous_read_user"] != "ro_user" || last["proposal_sha256"] != sha {
		t.Errorf("auditoría: %v", last)
	}
	noSecrets(t, "salida", out)
	noSecrets(t, "revisión", rev)
	noSecrets(t, "auditoría", f.auditLog())
	noSecrets(t, "catálogo", cat1)
	noSecrets(t, "drop-in", dropin)
	for _, pr := range tm.prompts {
		noSecrets(t, "prompt", pr)
	}
	// ningún archivo temporal persistente
	ents, _ := os.ReadDir(f.p("/etc/secure-executor/credentials"))
	for _, x := range ents {
		if strings.Contains(x.Name(), ".tmp") {
			t.Errorf("temporal persistente: %s", x.Name())
		}
	}
	// el respaldo conserva la credencial anterior (0600) y permite revertir
	var bk string
	for _, b := range f.listBackups() {
		if strings.HasSuffix(b, "read-credential") {
			bk = b
		}
	}
	if bk == "" {
		t.Fatal("sin respaldo")
	}
	bf := f.p("/var/backups/secure-executor/" + bk + "/files/" + escapePath(cOldRead))
	if b, err := os.ReadFile(bf); err != nil || string(b) != oldPw {
		t.Errorf("el respaldo no conserva la credencial anterior: %v", err)
	}
	filepath.Walk(f.p("/var/backups/secure-executor/"+bk), func(path string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("respaldo abierto: %s %o", path, fi.Mode().Perm())
		}
		if err == nil && fi.Mode().IsRegular() {
			b, _ := os.ReadFile(path)
			if strings.Contains(string(b), pwReadNew) {
				t.Errorf("el respaldo previo contiene la credencial nueva: %s", path)
			}
		}
		return nil
	})
	ro, err := f.ctl("rollback", "--backup", bk)
	mustOK(t, ro, err)
	if f.read(cOldRead) != oldPw || f.has(cNewRead) || f.read(cConns) != cat0 || f.read(cPolicy) != pol0 {
		t.Error("el rollback no devolvió el estado anterior")
	}
	if !strings.Contains(f.read(cDropin), "LoadCredential=db_pg_dev_read:") {
		t.Error("el rollback no restauró el drop-in")
	}
	noSecrets(t, "rollback", ro)
	// y show no revela secretos
	so, err := f.ctlX("", nil, "connection", "show", "--alias", "pg-dev")
	mustOK(t, so, err)
	noSecrets(t, "show", so)
}

func TestReadCredRestartSoloConLaBanderaYEnabledSeConserva(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	f.doChange("enable", "--alias", "pg-dev")
	r0 := f.called("systemctl restart")
	f.rcDo("pg-dev", "ro_nuevo", "--restart")
	if f.called("systemctl restart") != r0+1 {
		t.Errorf("--restart debía reiniciar una vez (%d → %d)", r0, f.called("systemctl restart"))
	}
	if !strings.Contains(f.read(cConns), `"enabled": true`) {
		t.Error("la conexión habilitada debía seguir habilitada")
	}
	if f.has(cOldRead) || !f.has(cNewRead) {
		t.Error("material tras --restart")
	}
}

func TestReadCredProposeRechazos(t *testing.T) {
	f := newFx(t, "")
	f.base()
	for name, args := range map[string][]string{
		"sin usuario":         {"--alias", "pg-dev"},
		"sin alias":           {"--read-user", "ro"},
		"contraseña por flag": {"--alias", "pg-dev", "--read-user", "ro", "--read-password", "x"},
		"password por flag":   {"--alias", "pg-dev", "--read-user", "ro", "--password", "x"},
		"espacio":             {"--alias", "pg-dev", "--read-user", "ro user"},
		"control":             {"--alias", "pg-dev", "--read-user", "ro\nuser"},
		"alias inválido":      {"--alias", "../x", "--read-user", "ro"},
		"largo":               {"--alias", "pg-dev", "--read-user", strings.Repeat("a", 300)},
		"argumento suelto":    {"--alias", "pg-dev", "--read-user", "ro", "sobrante"},
		"alias con espacio":   {"--alias", "pg dev", "--read-user", "ro"},
		"campo write":         {"--alias", "pg-dev", "--read-user", "ro", "--write-user", "rw"},
	} {
		prop, o, err := f.rcPropose("x.json", args...)
		if err == nil {
			t.Errorf("%s: debía rechazarse\n%s", name, o)
		}
		if _, serr := os.Stat(prop); serr == nil {
			t.Errorf("%s: se escribió la propuesta", name)
		}
	}
	if _, err := f.ctlX("", nil, "connection", "credentials", "propose-read", "--alias", "pg-dev", "--read-user", "ro"); err == nil {
		t.Error("sin --out debía fallar")
	}
	prop, _, err := f.rcPropose("a.json", "--alias", "pg-dev", "--read-user", "ro")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ctlX("", nil, "connection", "credentials", "propose-read", "--alias", "pg-dev", "--read-user", "ro2", "--out", prop); err == nil {
		t.Error("sobrescribió una propuesta existente")
	}
	p2, _, _ := f.rcPropose("b.json", "--alias", "pg-dev", "--read-user", "ro")
	a, _ := os.ReadFile(prop)
	b, _ := os.ReadFile(p2)
	if string(a) != string(b) {
		t.Error("propuesta no determinista")
	}
	for _, args := range [][]string{{"connection", "credentials"}, {"connection", "credentials", "rotate"}, {"connection", "credentials", "apply-read"}} {
		if _, err := f.ctlX("", asRoot(&fakeTerm{}), args...); err == nil {
			t.Errorf("%v debía fallar", args)
		}
	}
	dry := filepath.Join(t.TempDir(), "d.json")
	if o, err := f.ctlX("", nil, "--dry-run", "connection", "credentials", "propose-read", "--alias", "pg-dev", "--read-user", "ro", "--out", dry); err != nil {
		t.Errorf("dry-run propose: %v\n%s", err, o)
	}
	if _, err := os.Stat(dry); err == nil {
		t.Error("dry-run escribió la propuesta")
	}
}

func TestReadCredDenegaciones(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	mk := func(name string, args ...string) (string, *readCredProposal, string) {
		pr, o, err := f.rcPropose(name, args...)
		mustOK(t, o, err)
		p, sha := rcSha(f, pr)
		return pr, p, sha
	}
	pr, p, sha := mk("n.json", "--alias", "no-existe", "--read-user", "ro")
	f.rcDenied("alias inexistente", pr, "does not exist", p.phrase(sha))
	pr, p, sha = mk("s.json", "--alias", "pg-dev", "--read-user", "ro_user")
	f.rcDenied("mismo usuario que el vigente", pr, "SAME as the current one", p.phrase(sha))
	// producción
	out, err := f.ctl("connection", "add", "--alias", "pg-prod", "--engine", "postgresql", "--project", "demo", "--env", "prod", "--host", "db2.example.test", "--port", "5432",
		"--database", "app", "--read-user", "ro_user", "--read-password-file", f.src2("pwp", pwRead+"\n"))
	mustOK(t, out, err)
	pr, p, sha = mk("p.json", "--alias", "pg-prod", "--read-user", "ro_otro")
	f.rcDenied("producción", pr, "production blocked", p.phrase(sha))
	// Oracle
	op, _, err := f.propose("ora.json", "--alias", "ora-dev", "--engine", "oracle", "--project", "demo", "--env", "dev", "--host", "o.example.test", "--port", "2484", "--service-name", "FREEPDB1", "--read-user", "RO")
	if err != nil {
		t.Fatal(err)
	}
	mustOKTerm(t, f, []string{"APPLY ora-dev " + shaOf(f, op)[:8], pwRead, pwRead}, "connection", "apply", "--proposal", op)
	pr, p, sha = mk("o.json", "--alias", "ora-dev", "--read-user", "RO2")
	f.rcDenied("oracle", pr, "only the credential of PostgreSQL connections can be replaced", p.phrase(sha))
	// sin instalación
	g := newFx(t, "")
	g.base()
	gp, _, _ := g.rcPropose("i.json", "--alias", "pg-dev", "--read-user", "ro")
	if _, err := g.rcApply(&fakeTerm{}, "--proposal", gp); err == nil {
		t.Error("sin catálogo debía fallar")
	}
	// sin root / sin terminal
	pr, _, _ = mk("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
	if _, err := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 1000 } }, "connection", "credentials", "apply-read", "--proposal", pr); err == nil || !strings.Contains(err.Error(), "root") {
		t.Errorf("sin root: %v", err)
	}
	if _, err := f.ctlX("", asRoot(nil), "connection", "credentials", "apply-read", "--proposal", pr); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Errorf("sin terminal: %v", err)
	}
	if !strings.Contains(f.auditLog(), `"outcome":"denied"`) {
		t.Error("las denegaciones no se auditaron")
	}
}

func TestReadCredAmbientesQAyStagingSiProdNo(t *testing.T) {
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
		f.rcDo("pg-x", "ro_nuevo")
		if readOf(t, f.read(cConns), "pg-x").Read.User != "ro_nuevo" {
			t.Errorf("%s: sin sustitución", env)
		}
	}
}

func TestReadCredConservaLaCredencialDeEscritura(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	f.wcDo("pg-dev", "rw_user")
	w0 := f.read(cWrite)
	pol0 := f.read(cPolicy)
	f.rcDo("pg-dev", "ro_nuevo")
	c := readOf(t, f.read(cConns), "pg-dev")
	if !c.CanWrite() || c.Write.User != "rw_user" || c.Write.Secret != "db_pg_dev_write" || c.Read.User != "ro_nuevo" {
		t.Errorf("conexión: %+v", c)
	}
	if f.read(cWrite) != w0 || f.mode(cWrite) != 0o600 || f.read(cPolicy) != pol0 {
		t.Error("cambió la credencial de escritura o la política")
	}
	dropin := f.read(cDropin)
	if !strings.Contains(dropin, "LoadCredential=db_pg_dev_write:") || !strings.Contains(dropin, "LoadCredential=db_pg_dev_read_g2:") {
		t.Errorf("drop-in:\n%s", dropin)
	}
	// el usuario de lectura no puede coincidir con el de escritura
	pr, o, err := f.rcPropose("w.json", "--alias", "pg-dev", "--read-user", "rw_user")
	mustOK(t, o, err)
	p, sha := rcSha(f, pr)
	f.rcDenied("usuario de lectura = escritura", pr, "is the configured write user", p.phrase(sha))
	// la contraseña de lectura no puede ser la de escritura
	pr, o, err = f.rcPropose("w2.json", "--alias", "pg-dev", "--read-user", "ro_otro")
	mustOK(t, o, err)
	p, sha = rcSha(f, pr)
	before := f.state()
	out, err := f.rcApply(&fakeTerm{answers: []string{p.phrase(sha), pwWrite, pwWrite}}, "--proposal", pr)
	if err == nil || !strings.Contains(err.Error(), "different credentials") {
		t.Errorf("contraseña = escritura: %v", err)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambió: %v", d)
	}
	noSecrets(t, "salida", out)
}

func TestReadCredConfirmacionYContraseñas(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.rcPropose("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
	p, sha := rcSha(f, prop)
	good := p.phrase(sha)
	cases := []struct {
		name    string
		answers []string
		want    string
	}{
		{"frase incorrecta", []string{"si"}, "cancelled"},
		{"frase de otro hash", []string{"APPLY " + kindReadCred + " pg-dev 00000000"}, "cancelled"},
		{"frase de otro alias", []string{"APPLY " + kindReadCred + " otro " + sha[:8]}, "cancelled"},
		{"frase de ADM-005", []string{"APPLY " + kindWriteCred + " pg-dev " + sha[:8]}, "cancelled"},
		{"frase de connection apply", []string{"APPLY pg-dev " + sha[:8]}, "cancelled"},
		{"minúsculas", []string{strings.ToLower(good)}, "cancelled"},
		{"EOF", nil, "EOF"},
		{"contraseñas distintas", []string{good, pwReadNew, pwReadNew + "x"}, "do not match"},
		{"contraseña vacía", []string{good, "", ""}, "password"},
		{"con control", []string{good, "a\x01b", "a\x01b"}, "password"},
	}
	for _, c := range cases {
		before := f.state()
		tm := &fakeTerm{answers: c.answers}
		out, err := f.rcApply(tm, "--proposal", prop)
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
	f.rcDo("pg-dev", "ro_nuevo")
}

func TestReadCredPropuestasManipuladas(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.rcPropose("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
	good, _ := os.ReadFile(prop)
	_, sha := rcSha(f, prop)
	other := func(canon string) string {
		file, _ := writeEnvelope(readCredFormat, []byte(canon))
		return string(file)
	}
	c := `{"schema_version":1,"kind":"connection.read-credential","alias":"pg-dev","read_user":"ro_nuevo"}`
	cases := map[string]string{
		"hash alterado":        strings.Replace(string(good), sha[:6], "000000", 1),
		"usuario cambiado":     strings.Replace(string(good), "ro_nuevo", "otro_user", 1),
		"alias cambiado":       strings.Replace(string(good), `"alias":"pg-dev"`, `"alias":"pg-xxx"`, 1),
		"campo desconocido":    other(strings.Replace(c, `"read_user"`, `"password":"x","read_user"`, 1)),
		"campo contraseña":     other(strings.Replace(c, "}", `,"read_password":"x"}`, 1)),
		"no canónica espacios": other(strings.Replace(c, `","`, `", "`, 1)),
		"no canónica orden":    other(`{"alias":"pg-dev","schema_version":1,"kind":"connection.read-credential","read_user":"ro_nuevo"}`),
		"clave duplicada":      other(strings.Replace(c, `"read_user":"ro_nuevo"`, `"read_user":"ro_nuevo","read_user":"otro"`, 1)),
		"kind distinto":        other(strings.Replace(c, "connection.read-credential", "connection.write-credential", 1)),
		"esquema 2":            other(strings.Replace(c, `"schema_version":1`, `"schema_version":2`, 1)),
		"usuario vacío":        other(strings.Replace(c, `"ro_nuevo"`, `""`, 1)),
		"datos adicionales":    string(good) + `{"x":1}`,
		"formato de ADM-005":   strings.Replace(string(good), readCredFormat, writeCredFormat, 1),
		"formato de conexión":  strings.Replace(string(good), readCredFormat, proposalFormat, 1),
		"formato de change":    strings.Replace(string(good), readCredFormat, changeFormat, 1),
		"no es JSON":           "hola",
		"vacío":                "",
		"envoltorio con extra": strings.Replace(string(good), `{"format"`, `{"x":1,"format"`, 1),
		"usuario con espacio":  other(strings.Replace(c, `"ro_nuevo"`, `"ro nuevo"`, 1)),
		"enorme":               strings.Repeat("a", maxProposalBytes+10),
	}
	for name, content := range cases {
		path := filepath.Join(t.TempDir(), "m.json")
		_ = os.WriteFile(path, []byte(content), 0o600)
		before, r0 := f.state(), f.called("systemctl restart")
		tm := &fakeTerm{answers: []string{"APPLY " + kindReadCred + " pg-dev " + sha[:8], pwReadNew, pwReadNew}}
		out, err := f.rcApply(tm, "--proposal", path)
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
	ln := filepath.Join(t.TempDir(), "ln.json")
	_ = os.Symlink(prop, ln)
	if _, err := f.rcApply(&fakeTerm{}, "--proposal", ln); err == nil {
		t.Error("se siguió un enlace simbólico")
	}
	// cruce con los demás comandos
	wp, _, _ := f.wcPropose("w.json", "--alias", "pg-dev", "--write-user", "rw_user")
	if _, err := f.rcApply(&fakeTerm{}, "--proposal", wp); err == nil {
		t.Error("propuesta de ADM-005 aceptada por apply-read")
	}
	if _, err := f.wcApply(&fakeTerm{}, "--proposal", prop); err == nil {
		t.Error("propuesta de lectura aceptada por apply-write")
	}
	for _, args := range [][]string{{"connection", "apply"}, {"change", "apply"}} {
		if _, err := f.ctlX("", asRoot(&fakeTerm{}), append(args, "--proposal", prop)...); err == nil {
			t.Errorf("propuesta de lectura aceptada por %v", args)
		}
	}
}

// Fallos intermedios: el estado anterior se recupera íntegro y el nuevo secreto no queda.
func TestReadCredFallosIntermediosRestauranTodo(t *testing.T) {
	for _, point := range []string{"rcred-after-secret", "rcred-after-catalog", "after-config"} {
		f := newFx(t, "")
		f.wcBase()
		before := f.state()
		prop, _, _ := f.rcPropose("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
		p, sha := rcSha(f, prop)
		t.Setenv("SECEXCTL_TEST_FAIL", point)
		out, err := f.rcApply(&fakeTerm{answers: []string{p.phrase(sha), pwReadNew, pwReadNew}}, "--proposal", prop)
		os.Unsetenv("SECEXCTL_TEST_FAIL")
		if err == nil {
			t.Fatalf("%s: debía fallar", point)
		}
		if d := diffState(before, f.state()); len(d) != 0 {
			t.Errorf("%s: estado no restaurado: %v", point, d)
		}
		if f.has(cNewRead) || !f.has(cOldRead) {
			t.Errorf("%s: material de credenciales", point)
		}
		noSecrets(t, point, out)
		noSecrets(t, point, f.auditLog())
		ls := f.auditLines()
		if got := outcomes(ls[len(ls)-2:]); got != "started,failed" {
			t.Errorf("%s: auditoría %s", point, got)
		}
		out, err = f.rcApply(&fakeTerm{answers: []string{p.phrase(sha), pwReadNew, pwReadNew}}, "--proposal", prop)
		mustOK(t, out, err)
	}
}

func TestReadCredFalloAlRegenerarLoadCredentialRestaura(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	before := f.state()
	prop, _, _ := f.rcPropose("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
	p, sha := rcSha(f, prop)
	dp := f.p(cDropin)
	if err := os.Remove(dp); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dp, 0o755); err != nil { // el drop-in gestionado no se puede escribir (es un directorio)
		t.Fatal(err)
	}
	before = f.state()
	out, err := f.rcApply(&fakeTerm{answers: []string{p.phrase(sha), pwReadNew, pwReadNew}}, "--proposal", prop)
	if err == nil {
		t.Fatalf("debía fallar\n%s", out)
	}
	if f.has(cNewRead) || !f.has(cOldRead) || readOf(t, f.read(cConns), "pg-dev").Read.User != "ro_user" {
		t.Error("estado parcial tras fallar el drop-in")
	}
	_ = before
	noSecrets(t, "salida", out)
}

func TestReadCredFalloDeActivacionRestauraYConservaElMaterialAnterior(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	before := f.state()
	f.healthFail = true
	prop, _, _ := f.rcPropose("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
	p, sha := rcSha(f, prop)
	out, err := f.rcApply(&fakeTerm{answers: []string{p.phrase(sha), pwReadNew, pwReadNew}}, "--proposal", prop, "--restart")
	if err == nil {
		t.Fatalf("debía fallar (servicio no sano)\n%s", out)
	}
	f.healthFail = false
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("no se revirtió: %v", d)
	}
	if !f.has(cOldRead) || f.has(cNewRead) {
		t.Error("el material anterior debe seguir y el nuevo no")
	}
	noSecrets(t, "salida", out)
}

// Si no se puede retirar el material anterior, la configuración nueva ya es válida: no se revierte, se avisa y se audita.
func TestReadCredFalloAlRetirarElMaterialAnterior(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.rcPropose("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
	p, sha := rcSha(f, prop)
	t.Setenv("SECEXCTL_TEST_FAIL", "rcred-retire")
	out, err := f.rcApply(&fakeTerm{answers: []string{p.phrase(sha), pwReadNew, pwReadNew}}, "--proposal", prop)
	os.Unsetenv("SECEXCTL_TEST_FAIL")
	if err == nil || !strings.Contains(err.Error(), "could NOT be removed") {
		t.Fatalf("debía avisar del residuo: %v\n%s", err, out)
	}
	if readOf(t, f.read(cConns), "pg-dev").Read.Secret != "db_pg_dev_read_g2" || !f.has(cNewRead) {
		t.Error("la configuración nueva debía quedar aplicada")
	}
	if !f.has(cOldRead) {
		t.Error("el residuo debía existir en este caso")
	}
	if strings.Contains(f.read(cDropin), "LoadCredential=db_pg_dev_read:") {
		t.Error("el residuo no debe estar en LoadCredential")
	}
	ls := f.auditLines()
	if got := outcomes(ls[len(ls)-2:]); got != "started,applied" || !strings.Contains(ls[len(ls)-1]["error"].(string), "could NOT be removed") {
		t.Errorf("auditoría: %v", ls[len(ls)-1])
	}
	noSecrets(t, "salida", out)
}

func TestReadCredEstadoCambiaDuranteLaRevision(t *testing.T) {
	for name, mutate := range map[string]func(f *fx){
		"catálogo": func(f *fx) {
			c := f.read(cConns)
			f.write(cConns, strings.Replace(c, `"enabled": false`, `"enabled": true`, 1), 0600)
		},
		"política":             func(f *fx) { f.write(cPolicy, f.read(cPolicy)+"\n", 0600) },
		"credencial anterior":  func(f *fx) { f.write(cOldRead, "OTRA-COSA\n", 0600) },
		"nombre nuevo ocupado": func(f *fx) { f.write(cNewRead, "x\n", 0600) },
	} {
		f := newFx(t, "")
		f.wcBase()
		prop, _, _ := f.rcPropose("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
		p, sha := rcSha(f, prop)
		tm := &fakeTerm{answers: []string{p.phrase(sha), pwReadNew, pwReadNew}}
		hook := &lineHookTerm{fakeTerm: tm, onLine: func() { mutate(f) }}
		_, err := f.ctlX("", func(e *Env) { asRoot(tm)(e); e.OpenTerm = func() (terminal, error) { return hook, nil } }, "connection", "credentials", "apply-read", "--proposal", prop)
		if err == nil || !(strings.Contains(err.Error(), "changed during the review") || strings.Contains(err.Error(), "there is no free credential name")) {
			t.Errorf("%s: debía detectar el cambio: %v", name, err)
		}
		if readOf(t, f.read(cConns), "pg-dev").Read.User != "ro_user" {
			t.Errorf("%s: se aplicó algo con el estado cambiado", name)
		}
		if name != "nombre nuevo ocupado" && f.has(cNewRead) {
			t.Errorf("%s: se creó la credencial", name)
		}
		if name == "nombre nuevo ocupado" && f.read(cNewRead) != "x\n" {
			t.Errorf("%s: se sobrescribió un archivo ajeno", name)
		}
	}
}

func TestReadCredAuditoriaNoDisponibleNoAplicaNada(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.rcPropose("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
	_ = os.Remove(f.p("/var/backups/secure-executor/" + auditFile))
	if err := os.MkdirAll(f.p("/var/backups/secure-executor/"+auditFile), 0o700); err != nil {
		t.Fatal(err)
	}
	before := f.state()
	tm := &fakeTerm{}
	if _, err := f.rcApply(tm, "--proposal", prop); err == nil || !strings.Contains(err.Error(), "audit unavailable") {
		t.Fatalf("debía fallar por auditoría: %v", err)
	}
	if len(tm.prompts) != 0 {
		t.Error("se pidieron datos sin auditoría")
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
}

func TestReadCredSimulacroNoCambiaNadaNiPideSecretos(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.rcPropose("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
	before := f.state()
	tm := &fakeTerm{}
	out, err := f.ctlX("", asRoot(tm), "--dry-run", "connection", "credentials", "apply-read", "--proposal", prop)
	mustOK(t, out, err)
	if len(tm.prompts) != 0 {
		t.Errorf("el simulacro pidió datos: %v", tm.prompts)
	}
	for _, w := range []string{"REVIEW: READ CREDENTIAL REPLACEMENT", "ro_user  →  ro_nuevo", "pg-dev (conn-0001)", "Enabled:", "(does NOT change)", "Planned backup", "not restarted", "would be removed after validation", "dry run", "nothing was changed"} {
		if !strings.Contains(out, w) {
			t.Errorf("salida del simulacro sin %q:\n%s", w, out)
		}
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("el simulacro cambió: %v", d)
	}
	noSecrets(t, "salida", out)
	if _, err := f.ctlX("", asRoot(tm), "--dry-run", "connection", "credentials", "apply-read", "--proposal", f.mustRProp("o.json", "--alias", "no-existe", "--read-user", "ro")); err == nil {
		t.Error("el simulacro no aplicó la denegación")
	}
}

func (f *fx) mustRProp(name string, args ...string) string {
	f.t.Helper()
	p, o, err := f.rcPropose(name, args...)
	mustOK(f.t, o, err)
	return p
}

func TestReadCredUnaSeñalDuranteLaEscrituraNoDejaEstadoAMedias(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.rcPropose("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
	p, sha := rcSha(f, prop)
	tm := &fakeTerm{answers: []string{p.phrase(sha), pwReadNew, pwReadNew}}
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
	out, err := f.ctlX("", mod, "connection", "credentials", "apply-read", "--proposal", prop, "--restart")
	if !sent {
		t.Fatal("no se envió la señal")
	}
	mustOK(t, out, err)
	if !strings.Contains(out, "signal") || !f.has(cNewRead) || f.has(cOldRead) {
		t.Errorf("la operación debía terminar:\n%s", out)
	}
}

func TestReadCredSegundaSustitucion(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	f.rcDo("pg-dev", "ro_dos")
	if !f.has(cNewRead) {
		t.Fatal("falta g2")
	}
	f.rcDo("pg-dev", "ro_tres")
	g3 := "/etc/secure-executor/credentials/db_pg_dev_read_g3"
	if !f.has(g3) || f.has(cNewRead) || f.has(cOldRead) {
		t.Errorf("segunda sustitución: g3=%v g2=%v", f.has(g3), f.has(cNewRead))
	}
}

func TestReadCredCompatibilidadConADM002003005(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	f.rcDo("pg-dev", "ro_nuevo")
	f.wcDo("pg-dev", "rw_user") // ADM-005 tras ADM-006
	f.doChange("grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "change")
	f.doChange("enable", "--alias", "pg-dev")
	f.doChange("disable", "--alias", "pg-dev")
	f.setupConn("pg-dos", "--database", "otra", "--write-user", "rw2")
	// una conexión con escritura admite apply-read pero conserva su escritura
	f.rcDo("pg-dos", "ro_dos")
	c := readOf(t, f.read(cConns), "pg-dos")
	if !c.CanWrite() || c.Write.User != "rw2" || c.Read.User != "ro_dos" {
		t.Errorf("pg-dos: %+v", c)
	}
	// y apply-write sigue rechazando una conexión que ya tiene escritura
	pr, _, _ := f.wcPropose("d.json", "--alias", "pg-dos", "--write-user", "rw3")
	p, sha := wcSha(f, pr)
	f.wcDenied("ya tiene escritura", pr, "already has a write credential", p.phrase(sha))
}

func TestReadCredDaemonCargaElMaterial(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	f.rcDo("pg-dev", "ro_nuevo")
	e := newEnv(os.Stdout)
	e.Root = f.root
	cc, err := e.loadConns() // el MISMO analizador que usa el servidor (check-config)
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
	if !names["connections.json"] || !names["db_pg_dev_read_g2"] || names["db_pg_dev_read"] {
		t.Errorf("LoadCredential: %v", names)
	}
}

func TestReadCredPreservesDirecto(t *testing.T) {
	old := `{"version":1,"connections":[{"id":"c1","alias":"a","credentials":{"read":{"user":"r","secret":"s"},"write":{"user":"w","secret":"sw"}},"limits":{"max_rows":5}},{"id":"c2","alias":"b","credentials":{"read":{"user":"r2","secret":"s2"}}}],"x":1}`
	good := `{"version":1,"connections":[{"id":"c1","alias":"a","credentials":{"read":{"user":"nr","secret":"ns"},"write":{"user":"w","secret":"sw"}},"limits":{"max_rows":5}},{"id":"c2","alias":"b","credentials":{"read":{"user":"r2","secret":"s2"}}}],"x":1}`
	if err := readCredPreserves([]byte(old), []byte(good), "a", "nr", "ns"); err != nil {
		t.Fatalf("caso válido: %v", err)
	}
	bad := map[string]string{
		"límite":              strings.Replace(good, `"max_rows":5`, `"max_rows":6`, 1),
		"escritura":           strings.Replace(good, `"secret":"sw"`, `"secret":"sx"`, 1),
		"escritura quitada":   strings.Replace(good, `,"write":{"user":"w","secret":"sw"}`, ``, 1),
		"otra conexión":       strings.Replace(good, `"user":"r2"`, `"user":"r3"`, 1),
		"campo nuevo":         strings.Replace(good, `"x":1`, `"x":1,"y":2`, 1),
		"usuario distinto":    strings.Replace(good, `"user":"nr"`, `"user":"zz"`, 1),
		"referencia distinta": strings.Replace(good, `"secret":"ns"`, `"secret":"zz"`, 1),
		"id":                  strings.Replace(good, `"id":"c1"`, `"id":"c9"`, 1),
	}
	for name, b := range bad {
		if err := readCredPreserves([]byte(old), []byte(b), "a", "nr", "ns"); err == nil {
			t.Errorf("%s: debía rechazarse", name)
		}
	}
	if err := readCredPreserves([]byte(old), []byte(good), "zz", "nr", "ns"); err == nil {
		t.Error("alias ausente debía rechazarse")
	}
}

func TestReadCredValidateDirecto(t *testing.T) {
	ok := readCredProposal{SchemaVersion: 1, Kind: kindReadCred, Alias: "pg-dev", ReadUser: "u"}
	if err := ok.validate(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(p *readCredProposal){
		"esquema": func(p *readCredProposal) { p.SchemaVersion = 2 },
		"kind":    func(p *readCredProposal) { p.Kind = kindWriteCred },
		"alias":   func(p *readCredProposal) { p.Alias = "../x" },
		"alias2":  func(p *readCredProposal) { p.Alias = "A B" },
		"vacío":   func(p *readCredProposal) { p.ReadUser = "" },
		"espacio": func(p *readCredProposal) { p.ReadUser = "a b" },
		"largo":   func(p *readCredProposal) { p.ReadUser = strings.Repeat("a", 254) },
	} {
		p := ok
		mod(&p)
		if p.validate() == nil {
			t.Errorf("%s: debía rechazarse", name)
		}
	}
}

func TestReadCredPermisosYArchivos(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	f.rcDo("pg-dev", "ro_nuevo")
	for _, p := range []string{cNewRead, cConns} {
		if f.mode(p) != 0o600 {
			t.Errorf("%s modo %o", p, f.mode(p))
		}
	}
	var m map[string]any
	_ = json.Unmarshal([]byte(f.read(cConns)), &m)
	if m["connections"] == nil {
		t.Error("catálogo ilegible")
	}
}

func TestReadCredConTerminalRealSinEco(t *testing.T) {
	f := newFx(t, "")
	f.wcBase()
	prop, _, _ := f.rcPropose("r.json", "--alias", "pg-dev", "--read-user", "ro_nuevo")
	p, sha := rcSha(f, prop)
	m, slave := openPTY(t)
	type res struct {
		out string
		err error
	}
	done := make(chan res, 1)
	go func() {
		o, err := f.ctlX("", func(e *Env) {
			e.EnforceAdmin, e.EUID, e.SudoUID, e.TTYPath = true, func() int { return 0 }, "1000", slave
		}, "connection", "credentials", "apply-read", "--proposal", prop)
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
	for _, line := range []string{p.phrase(sha), pwReadNew, pwReadNew} {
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
	if !f.has(cNewRead) || f.has(cOldRead) {
		t.Error("no se sustituyó la credencial")
	}
	if strings.Count(seen, pwReadNew) != 0 {
		t.Error("la contraseña apareció en el terminal")
	}
	if !strings.Contains(seen, p.phrase(sha)) {
		t.Error("la frase de confirmación debía verse")
	}
}

func TestReadCredFraseExacta(t *testing.T) {
	p := &readCredProposal{Alias: "pg-dev"}
	if got := p.phrase("0123456789abcdef"); got != "APPLY connection.read-credential pg-dev 01234567" {
		t.Errorf("frase: %q", got)
	}
}
