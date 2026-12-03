package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// ADM-002: connection propose / apply. Raíz aislada, terminal simulado y credenciales FICTICIAS.

// fakeTerm es un terminal guionizado: cada lectura consume la siguiente respuesta.
type fakeTerm struct {
	answers []string
	log     strings.Builder // lo que se muestra al operador
	prompts []string
	closed  bool
}

func (t *fakeTerm) Write(s string) { t.log.WriteString(s) }
func (t *fakeTerm) next(p string) (string, error) {
	t.prompts = append(t.prompts, p)
	if len(t.answers) == 0 {
		return "", fmt.Errorf("EOF del terminal: %w", io.EOF)
	}
	a := t.answers[0]
	t.answers = t.answers[1:]
	return a, nil
}
func (t *fakeTerm) ReadLine(p string) (string, error)   { t.log.WriteString(p); return t.next(p) }
func (t *fakeTerm) ReadSecret(p string) (string, error) { t.log.WriteString(p); return t.next(p) }
func (t *fakeTerm) Close() error                        { t.closed = true; return nil }

func asRoot(t *fakeTerm) func(*Env) {
	return func(e *Env) {
		e.EnforceAdmin = true
		e.EUID = func() int { return 0 }
		e.SudoUID = "1000"
		if t != nil {
			e.OpenTerm = func() (terminal, error) { return t, nil }
		} else {
			e.OpenTerm = func() (terminal, error) { return nil, errors.New("se requiere una terminal interactiva") }
		}
	}
}

func (f *fx) propose(name string, extra ...string) (string, string, error) {
	f.t.Helper()
	out := filepath.Join(f.t.TempDir(), name)
	args := append([]string{"connection", "propose", "--out", out}, extra...)
	o, err := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 1000 } }, args...) // SIN root
	return out, o, err
}

func pgArgs(alias string) []string {
	return []string{"--alias", alias, "--engine", "postgresql", "--project", "demo", "--env", "dev", "--host", "db1.example.test", "--port", "5432", "--database", "app", "--read-user", "ro_user"}
}

func (f *fx) auditLog() string {
	b, _ := os.ReadFile(f.p("/var/backups/secure-executor/" + auditFile))
	return string(b)
}

func shaOf(f *fx, proposal string) string {
	b, err := os.ReadFile(proposal)
	if err != nil {
		f.t.Fatal(err)
	}
	_, sha, err := parseProposal(b)
	if err != nil {
		f.t.Fatal(err)
	}
	return sha
}

func TestProposePostgresSinRootSinSecretosYDeterminista(t *testing.T) {
	f := newFx(t, "")
	before := f.state()
	p1, out, err := f.propose("a.json", pgArgs("pg-dev")...)
	mustOK(t, out, err)
	p2, out, err := f.propose("b.json", pgArgs("pg-dev")...)
	mustOK(t, out, err)
	a, _ := os.ReadFile(p1)
	b, _ := os.ReadFile(p2)
	if string(a) != string(b) {
		t.Fatal("la propuesta no es determinista")
	}
	sha := shaOf(f, p1)
	if !strings.Contains(out, sha) {
		t.Errorf("la salida debe mostrar el SHA-256:\n%s", out)
	}
	for _, bad := range []string{"password", "secret", pwRead} {
		if strings.Contains(strings.ToLower(string(a)), bad) {
			t.Errorf("la propuesta contiene %q", bad)
		}
	}
	if strings.Contains(string(a), `"enabled"`) {
		t.Error("la propuesta no debe decidir el estado")
	}
	if fi, _ := os.Stat(p1); fi.Mode().Perm() != 0o600 {
		t.Errorf("permisos de la propuesta: %v", fi.Mode().Perm())
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("propose cambió el sistema: %v", d)
	}
	// no sobrescribe en silencio
	if _, err := f.ctlX("", nil, append([]string{"connection", "propose", "--out", p1}, pgArgs("pg-dev")...)...); err == nil {
		t.Error("sobrescribió un archivo existente")
	}
	if c, _ := os.ReadFile(p1); string(c) != string(a) {
		t.Error("el archivo existente cambió")
	}
	// enlace simbólico como destino
	ln := filepath.Join(t.TempDir(), "ln.json")
	_ = os.Symlink(filepath.Join(t.TempDir(), "x"), ln)
	if _, err := f.ctlX("", nil, append([]string{"connection", "propose", "--out", ln}, pgArgs("pg-dev")...)...); err == nil {
		t.Error("escribió a través de un enlace simbólico")
	}
	// sin --out
	if _, err := f.ctlX("", nil, append([]string{"connection", "propose"}, pgArgs("pg-dev")...)...); err == nil {
		t.Error("sin --out debía fallar")
	}
}

func TestProposeRechazaContraseñasCamposDesconocidosYProduccion(t *testing.T) {
	f := newFx(t, "")
	cases := map[string][]string{
		"password-file":       append(pgArgs("pg-dev"), "--read-password-file", "/x"),
		"password-stdin":      append(pgArgs("pg-dev"), "--read-password-stdin"),
		"password":            append(pgArgs("pg-dev"), "--password", pwRead),
		"grant-aprobar":       append(pgArgs("pg-dev"), "--grant-agent", "approve"),
		"grant-desconocido":   append(pgArgs("pg-dev"), "--grant-agent", "query,drop"),
		"grant-change-sin-rw": append(pgArgs("pg-dev"), "--grant-agent", "query,change"),
		"grant-auto-sin-chg":  append(pgArgs("pg-dev"), "--write-user", "rw", "--grant-agent", "query,auto"),
		"produccion":          {"--alias", "pg-prod", "--engine", "postgresql", "--project", "demo", "--env", "prod", "--host", "db1.example.test", "--port", "5432", "--database", "app", "--read-user", "ro"},
		"alias-malo":          {"--alias", "Mal Alias", "--engine", "postgresql", "--project", "demo", "--env", "dev", "--host", "h", "--port", "5432", "--database", "a", "--read-user", "ro"},
		"sin-destino":         {"--alias", "x1", "--engine", "postgresql", "--project", "demo", "--env", "dev", "--read-user", "ro"},
		"oracle-write":        {"--alias", "o1", "--engine", "oracle", "--project", "demo", "--env", "dev", "--host", "h.example.test", "--port", "2484", "--service-name", "S", "--read-user", "ro", "--write-user", "w"},
		"tls-disable-remoto":  append(pgArgs("pg-dev"), "--tls-mode", "disable"),
		"usuario-con-espacio": {"--alias", "x2", "--engine", "postgresql", "--project", "demo", "--env", "dev", "--host", "h.example.test", "--port", "5432", "--database", "a", "--read-user", "r o"},
		"engine-raro":         {"--alias", "x3", "--engine", "mysql", "--project", "demo", "--env", "dev", "--host", "h", "--port", "1", "--read-user", "ro"},
	}
	for name, args := range cases {
		out := filepath.Join(t.TempDir(), name+".json")
		if o, err := f.ctlX("", nil, append([]string{"connection", "propose", "--out", out}, args...)...); err == nil {
			t.Errorf("%s: debía rechazarse\n%s", name, o)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: se creó un archivo", name)
		}
	}
}

func TestApplyPostgresRevisionConfirmacionYSecretosProtegidos(t *testing.T) {
	f := newFx(t, "")
	f.base()
	policyBefore := f.read("/etc/secure-executor/policy.json")
	acctBefore := f.read("/etc/secure-executor/accounts.json")
	prop, _, err := f.propose("pg.json", append(pgArgs("pg-dev"), "--schemas", "public,ventas", "--max-rows", "500")...)
	if err != nil {
		t.Fatal(err)
	}
	sha := shaOf(f, prop)
	tm := &fakeTerm{answers: []string{"APPLY pg-dev " + sha[:8], pwRead, pwRead}}
	r0 := f.called("systemctl restart")
	out, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	rev := tm.log.String()
	for _, want := range []string{"pg-dev", "PostgreSQL", "demo / dev", "db1.example.test:5432", "Database:              app", "ro_user", "DISABLED", "NONE", sha, "SUDO_UID=1000", "public, ventas", "max_rows=500", "NOT proof that a human is present"} {
		if !strings.Contains(rev, want) {
			t.Errorf("la revisión no muestra %q:\n%s", want, rev)
		}
	}
	conns := f.read("/etc/secure-executor/connections.json")
	if !strings.Contains(conns, `"alias": "pg-dev"`) || !strings.Contains(conns, `"enabled": false`) {
		t.Errorf("conexión mal registrada:\n%s", conns)
	}
	if f.mode("/etc/secure-executor/credentials/db_pg_dev_read") != 0o600 {
		t.Error("credencial sin 0600")
	}
	if got := f.read("/etc/secure-executor/credentials/db_pg_dev_read"); strings.TrimSpace(got) != pwRead {
		t.Error("credencial no guardada")
	}
	if f.read("/etc/secure-executor/policy.json") != policyBefore || f.read("/etc/secure-executor/accounts.json") != acctBefore {
		t.Error("la política o las cuentas cambiaron")
	}
	if f.called("systemctl restart") != r0 {
		t.Error("se reinició el servicio sin --restart")
	}
	noSecrets(t, "salida", out)
	noSecrets(t, "terminal", rev)
	// auditoría
	lg := f.auditLog()
	for _, want := range []string{`"event":"connection.apply"`, `"outcome":"applied"`, `"alias":"pg-dev"`, `"engine":"postgresql"`, `"environment":"dev"`, `"proposal_sha256":"` + sha, `"effective_uid":0`, `"reported_sudo_uid":"1000"`, `"interactive"`} {
		if !strings.Contains(lg, want) {
			t.Errorf("auditoría sin %s:\n%s", want, lg)
		}
	}
	noSecrets(t, "auditoría", lg)
	if fi, _ := os.Stat(f.p("/var/backups/secure-executor/" + auditFile)); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Error("el registro de auditoría debe ser 0600")
	}
	// ninguna contraseña en ningún archivo del respaldo/estado fuera de la credencial
	filepath.Walk(f.root, func(p string, fi os.FileInfo, _ error) error {
		if fi != nil && fi.Mode().IsRegular() && !strings.HasSuffix(p, "credentials/db_pg_dev_read") {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), pwRead) && !strings.Contains(p, "/backups/") {
				t.Errorf("contraseña en %s", p)
			}
		}
		return nil
	})
}

func TestApplyRestartReiniciaSoloConLaBandera(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.startHealth()
	prop, _, _ := f.propose("pg.json", pgArgs("pg-dev")...)
	sha := shaOf(f, prop)
	tm := &fakeTerm{answers: []string{"APPLY pg-dev " + sha[:8], pwRead, pwRead}}
	r0 := f.called("systemctl restart")
	out, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop, "--restart")
	mustOK(t, out, err)
	if f.called("systemctl restart") <= r0 {
		t.Error("--restart debía reiniciar")
	}
}

func TestApplyOracleConWalletYCAPidenMaterialAlOperador(t *testing.T) {
	f := newFx(t, "")
	f.base()
	prop, _, err := f.propose("ora.json", "--alias", "ora-dev", "--engine", "oracle", "--project", "demo", "--env", "dev", "--host", "o.example.test", "--port", "2484",
		"--service-name", "FREEPDB1", "--read-user", "RO", "--with-wallet", "--with-wallet-password")
	if err != nil {
		t.Fatal(err)
	}
	sha := shaOf(f, prop)
	wal := f.walletSrc(map[string]string{"cwallet.sso": "SSO-FICTICIO"})
	tm := &fakeTerm{answers: []string{"APPLY ora-dev " + sha[:8], pwRead, pwRead, wal, pwWal, pwWal}}
	out, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(tm.log.String(), "Oracle (read only)") || !strings.Contains(tm.log.String(), "Oracle wallet") {
		t.Errorf("revisión incompleta:\n%s", tm.log.String())
	}
	if !f.has("/etc/secure-executor/wallets/db_ora_dev_wallet/cwallet.sso") || f.mode("/etc/secure-executor/credentials/db_ora_dev_walletpw") != 0o600 {
		t.Error("wallet o contraseña del wallet sin proteger")
	}
	noSecrets(t, "salida", out)
	noSecrets(t, "auditoría", f.auditLog())
	if !strings.Contains(f.read("/etc/secure-executor/connections.json"), `"enabled": false`) {
		t.Error("Oracle debía nacer deshabilitada")
	}
	// Oracle no admite escrituras (propuesta con write-user ya se rechaza en propose; aquí se comprueba el catálogo)
	if strings.Contains(f.read("/etc/secure-executor/connections.json"), `"write"`) {
		t.Error("Oracle con credencial de escritura")
	}

	// PostgreSQL con CA (y credencial de escritura): el operador teclea la ruta
	prop2, _, err := f.propose("pg2.json", append(pgArgs("pg-tls"), "--with-ca", "--write-user", "rw_user")...)
	if err != nil {
		t.Fatal(err)
	}
	sha2 := shaOf(f, prop2)
	tm2 := &fakeTerm{answers: []string{"APPLY pg-tls " + sha2[:8], pwRead, pwRead, pwWrite, pwWrite, f.src2("ca.pem", pemCrt)}}
	out, err = f.ctlX("", asRoot(tm2), "connection", "apply", "--proposal", prop2)
	mustOK(t, out, err)
	if f.mode("/etc/secure-executor/credentials/db_pg_tls_write") != 0o600 || f.mode("/etc/secure-executor/credentials/db_pg_tls_ca") != 0o600 {
		t.Error("permisos de secretos")
	}
	noSecrets(t, "salida2", out)
	// Oracle con CA y mTLS
	prop3, _, err := f.propose("ora2.json", "--alias", "ora-mtls", "--engine", "oracle", "--project", "demo", "--env", "dev", "--host", "o2.example.test", "--port", "2484",
		"--service-name", "FREEPDB1", "--read-user", "RO", "--with-ca", "--with-client-cert")
	if err != nil {
		t.Fatal(err)
	}
	sha3 := shaOf(f, prop3)
	tm3 := &fakeTerm{answers: []string{"APPLY ora-mtls " + sha3[:8], pwRead, pwRead, f.src2("ca3.pem", pemCrt), f.src2("c3.pem", pemCrt), f.src2("k3.pem", pemKey)}}
	out, err = f.ctlX("", asRoot(tm3), "connection", "apply", "--proposal", prop3)
	mustOK(t, out, err)
	if f.mode("/etc/secure-executor/credentials/db_ora_mtls_key") != 0o600 {
		t.Error("clave de cliente sin 0600")
	}
	noSecrets(t, "salida3", out)
	// una ruta de material que no es PEM se rechaza sin cambiar nada
	prop4, _, _ := f.propose("pg4.json", append(pgArgs("pg-badca"), "--with-ca")...)
	sha4 := shaOf(f, prop4)
	before := f.state()
	tm4 := &fakeTerm{answers: []string{"APPLY pg-badca " + sha4[:8], pwRead, pwRead, f.src2("mal.pem", "no es pem")}}
	if _, err := f.ctlX("", asRoot(tm4), "connection", "apply", "--proposal", prop4); err == nil {
		t.Error("CA inválida aceptada")
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
}

func TestApplyRechazaPropuestasMalformadasManipuladasOAjenas(t *testing.T) {
	f := newFx(t, "")
	f.base()
	prop, _, _ := f.propose("pg.json", pgArgs("pg-dev")...)
	good, _ := os.ReadFile(prop)
	sha := shaOf(f, prop)
	mut := func(old, new string) []byte { return []byte(strings.Replace(string(good), old, new, 1)) }
	cases := map[string][]byte{
		"vacío":                 {},
		"no-json":               []byte("rm -rf /"),
		"manipulada-puerto":     mut(`"port":5432`, `"port":5433`),
		"manipulada-host":       mut("db1.example.test", "evil.example.test"),
		"hash-incorrecto":       mut(sha, strings.Repeat("0", 64)),
		"hash-corto":            mut(sha, sha[:10]),
		"campo-desconocido":     mut(`"alias":"pg-dev"`, `"alias":"pg-dev","enabled":true`),
		"campo-envoltorio":      mut(`{"format"`, `{"x":1,"format"`),
		"formato-ajeno":         mut(proposalFormat, "otro/formato"),
		"datos-adicionales":     append(append([]byte{}, good...), []byte(`{"a":1}`)...),
		"con-espacios":          mut(`"alias":"pg-dev"`, `"alias": "pg-dev"`),
		"clave-duplicada":       mut(`"alias":"pg-dev"`, `"alias":"pg-dev","alias":"pg-dev"`),
		"schema-futuro":         mut(`"schema_version":1`, `"schema_version":2`),
		"comandos-en-un-campo":  mut(`"app"`, `"app;rm"`),
		"produccion-manipulada": mut(`"environment":"dev"`, `"environment":"prod"`),
		"demasiado-grande":      []byte(strings.Repeat("a", maxProposalBytes+10)),
	}
	before := f.state()
	for name, b := range cases {
		p := filepath.Join(t.TempDir(), "p.json")
		_ = os.WriteFile(p, b, 0o600)
		tm := &fakeTerm{answers: []string{"APPLY pg-dev " + sha[:8], pwRead, pwRead}}
		r0 := f.called("systemctl")
		if o, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", p); err == nil {
			t.Errorf("%s: debía rechazarse\n%s", name, o)
		}
		if len(tm.prompts) != 0 {
			t.Errorf("%s: se pidieron datos al operador antes de validar", name)
		}
		if f.called("systemctl") != r0 {
			t.Errorf("%s: tocó el servicio", name)
		}
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("un rechazo dejó cambios: %v", d)
	}
}

func TestApplyEnlaceSimbolicoYSustitucionDeArchivo(t *testing.T) {
	f := newFx(t, "")
	f.base()
	prop, _, _ := f.propose("pg.json", pgArgs("pg-dev")...)
	sha := shaOf(f, prop)
	ln := filepath.Join(t.TempDir(), "ln.json")
	if err := os.Symlink(prop, ln); err != nil {
		t.Fatal(err)
	}
	tm := &fakeTerm{answers: []string{"APPLY pg-dev " + sha[:8], pwRead, pwRead}}
	if _, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", ln); err == nil {
		t.Error("siguió un enlace simbólico")
	}
	if _, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", filepath.Dir(prop)); err == nil {
		t.Error("aceptó un directorio")
	}
	// sustitución: el archivo cambia DESPUÉS de la lectura (mientras el operador teclea): se aplica lo que se revisó
	other, _, _ := f.propose("otro.json", "--alias", "pg-otro", "--engine", "postgresql", "--project", "demo", "--env", "dev", "--host", "otro.example.test", "--port", "5432", "--database", "app", "--read-user", "ro")
	otherB, _ := os.ReadFile(other)
	tm2 := &fakeTerm{}
	tm2.answers = []string{"APPLY pg-dev " + sha[:8], pwRead, pwRead}
	swapped := false
	e2 := func(e *Env) {
		asRoot(tm2)(e)
		e.OpenTerm = func() (terminal, error) {
			return &swapTerm{fakeTerm: tm2, onSecret: func() { _ = os.WriteFile(prop, otherB, 0o600); swapped = true }}, nil
		}
	}
	out, err := f.ctlX("", e2, "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	if !swapped {
		t.Fatal("la prueba no sustituyó el archivo")
	}
	c := f.read("/etc/secure-executor/connections.json")
	if !strings.Contains(c, "db1.example.test") || strings.Contains(c, "otro.example.test") || !strings.Contains(c, `"alias": "pg-dev"`) {
		t.Errorf("se aplicó algo distinto de lo revisado:\n%s", c)
	}
}

type swapTerm struct {
	*fakeTerm
	onSecret func()
	done     bool
}

func (s *swapTerm) ReadSecret(p string) (string, error) {
	if !s.done {
		s.done = true
		s.onSecret()
	}
	return s.fakeTerm.ReadSecret(p)
}

func TestApplyDenegacionesSinCambiosNiReinicios(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.startHealth()
	prop, _, _ := f.propose("pg.json", pgArgs("pg-dev")...)
	sha := shaOf(f, prop)
	phrase := "APPLY pg-dev " + sha[:8]
	worker, _ := newEnvAt(f).user("claude-worker")
	type tc struct {
		name string
		mod  func(*Env)
		ans  []string
	}
	cases := []tc{
		{"sin-terminal", asRoot(nil), nil},
		{"sin-root", func(e *Env) {
			asRoot(&fakeTerm{answers: []string{phrase, pwRead, pwRead}})(e)
			e.EUID = func() int { return 1000 }
		}, nil},
		{"confirmacion-incorrecta", nil, []string{"si", pwRead, pwRead}},
		{"confirmacion-otro-hash", nil, []string{"APPLY pg-dev 00000000", pwRead, pwRead}},
		{"confirmacion-otro-alias", nil, []string{"APPLY otro " + sha[:8], pwRead, pwRead}},
		{"confirmacion-vacia", nil, []string{"", pwRead, pwRead}},
		{"contraseña-vacia", nil, []string{phrase, "", ""}},
		{"contraseñas-distintas", nil, []string{phrase, pwRead, pwRead + "x"}},
		{"eof-en-la-contraseña", nil, []string{phrase, pwRead}},
		{"contraseña-con-control", nil, []string{phrase, "a\x07b", "a\x07b"}},
	}
	before := f.state()
	r0 := f.called("systemctl")
	for _, c := range cases {
		tm := &fakeTerm{answers: c.ans}
		mod := c.mod
		if mod == nil {
			mod = asRoot(tm)
		}
		if o, err := f.ctlX("", mod, "connection", "apply", "--proposal", prop, "--restart"); err == nil {
			t.Errorf("%s: debía denegarse\n%s", c.name, o)
		} else {
			noSecrets(t, c.name, o)
		}
		if d := diffState(before, f.state()); len(d) != 0 {
			t.Errorf("%s: dejó cambios: %v", c.name, d)
		}
	}
	if f.called("systemctl") != r0 {
		t.Error("una denegación tocó el servicio")
	}
	lg := f.auditLog()
	if !strings.Contains(lg, `"outcome":"denied"`) || strings.Contains(lg, `"outcome":"applied"`) {
		t.Errorf("auditoría de denegaciones:\n%s", lg)
	}
	noSecrets(t, "auditoría", lg)
	// alias duplicado (antes de pedir secretos)
	tm := &fakeTerm{answers: []string{phrase, pwRead, pwRead}}
	mustOK(t, "", func() error {
		o, e := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop)
		_ = o
		return e
	}())
	tm2 := &fakeTerm{answers: []string{phrase, pwRead, pwRead}}
	if _, err := f.ctlX("", asRoot(tm2), "connection", "apply", "--proposal", prop); err == nil {
		t.Error("alias duplicado aceptado")
	}
	if len(tm2.prompts) != 0 {
		t.Error("alias duplicado: se pidió información antes de rechazar")
	}
	// alias de una cuenta Brevo
	pb, _, _ := f.propose("br.json", pgArgs("tienda-a")...)
	shab := shaOf(f, pb)
	tm3 := &fakeTerm{answers: []string{"APPLY tienda-a " + shab[:8], pwRead, pwRead}}
	if _, err := f.ctlX("", asRoot(tm3), "connection", "apply", "--proposal", pb); err == nil {
		t.Error("alias de cuenta Brevo aceptado")
	}
	_ = worker
}

func TestApplyDifiereDelRechazoHeredadoDeRequireAdmin(t *testing.T) {
	f := newFx(t, "")
	f.base()
	worker, ok := newEnvAt(f).user("claude-worker")
	if !ok {
		t.Fatal("falta claude-worker")
	}
	agentSudo := func(e *Env) {
		e.EnforceAdmin = true
		e.EUID = func() int { return 0 }
		e.SudoUID = fmt.Sprint(worker.UID)
	}
	// la vía por banderas conserva la denegación para un agente
	pw := f.src2("pw", pwRead)
	add := []string{"connection", "add", "--alias", "pg-x", "--engine", "postgresql", "--project", "demo", "--env", "dev", "--host", "n.example.test", "--port", "5432", "--database", "app", "--read-user", "ro", "--read-password-file", pw}
	before := f.state()
	if _, err := f.ctlX("", agentSudo, add...); err == nil {
		t.Fatal("la vía por banderas debía seguir denegando al agente")
	}
	for _, a := range [][]string{{"connection", "enable", "--alias", "pg-x"}, {"connection", "disable", "--alias", "pg-x"}, {"policy", "migrate-v2"}} {
		if _, err := f.ctlX("", agentSudo, a...); err == nil {
			t.Errorf("%v debía seguir denegado", a)
		}
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	// la vía interactiva es una vía distinta: con root y terminal y la misma identidad reportada, procede y lo registra
	prop, _, _ := f.propose("pg.json", pgArgs("pg-dev")...)
	sha := shaOf(f, prop)
	tm := &fakeTerm{answers: []string{"APPLY pg-dev " + sha[:8], pwRead, pwRead}}
	mod := func(e *Env) { asRoot(tm)(e); e.SudoUID = fmt.Sprint(worker.UID) }
	out, err := f.ctlX("", mod, "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(f.auditLog(), fmt.Sprintf(`"reported_sudo_uid":"%d"`, worker.UID)) {
		t.Error("la identidad reportada debe quedar en la auditoría")
	}
	if !strings.Contains(tm.log.String(), "NOT proof that a human is present") {
		t.Error("la revisión debe advertir que SUDO_UID no prueba intervención humana")
	}
}

func TestApplyFallosDeEscrituraRestauranTodo(t *testing.T) {
	for _, point := range []string{"conn-after-secrets", "after-config"} {
		f := newFx(t, "")
		f.base()
		f.startHealth()
		before := f.state()
		prop, _, _ := f.propose("pg.json", pgArgs("pg-dev")...)
		sha := shaOf(f, prop)
		tm := &fakeTerm{answers: []string{"APPLY pg-dev " + sha[:8], pwRead, pwRead}}
		f.t.Setenv("SECEXCTL_TEST_FAIL", point)
		out, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop)
		os.Unsetenv("SECEXCTL_TEST_FAIL")
		if err == nil {
			t.Fatalf("%s: debía fallar", point)
		}
		noSecrets(t, point, out)
		if d := diffState(before, f.state()); len(d) != 0 {
			t.Errorf("%s: estado no restaurado: %v", point, d)
		}
		lg := f.auditLog()
		if !strings.Contains(lg, `"outcome":"denied"`) && !strings.Contains(lg, `"outcome":"failed"`) {
			t.Errorf("%s: fallo sin auditar:\n%s", point, lg)
		}
		noSecrets(t, point, lg)
	}
}

func TestApplyUnaSeñalDuranteLaEscrituraNoDejaEstadoAMedias(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.startHealth()
	prop, _, _ := f.propose("pg.json", pgArgs("pg-dev")...)
	sha := shaOf(f, prop)
	tm := &fakeTerm{answers: []string{"APPLY pg-dev " + sha[:8], pwRead, pwRead}}
	sent := false
	mod := func(e *Env) {
		asRoot(tm)(e)
		inner := e.Run
		e.Run = func(name string, args ...string) (string, error) {
			if !sent && name == "systemctl" {
				sent = true
				_ = syscall.Kill(os.Getpid(), syscall.SIGINT) // durante la activación
				time.Sleep(50 * time.Millisecond)
			}
			return inner(name, args...)
		}
	}
	out, err := f.ctlX("", mod, "connection", "apply", "--proposal", prop, "--restart")
	if !sent {
		t.Fatal("no se envió la señal")
	}
	mustOK(t, out, err)
	if !strings.Contains(out, "signal") {
		t.Error("debía avisar de la señal recibida")
	}
	if !strings.Contains(f.read("/etc/secure-executor/connections.json"), "pg-dev") {
		t.Error("la operación no terminó")
	}
}

func TestApplySimulacroNoCambiaNadaNiPideTerminal(t *testing.T) {
	f := newFx(t, "")
	f.base()
	before := f.state()
	prop, _, _ := f.propose("pg.json", pgArgs("pg-dev")...)
	r0 := f.called("systemctl")
	out, err := f.ctlX("", asRoot(nil), "--dry-run", "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(out, "REVIEW") || !strings.Contains(out, "nothing was changed") {
		t.Errorf("simulacro:\n%s", out)
	}
	if d := diffState(before, f.state()); len(d) != 0 || f.called("systemctl") != r0 || f.auditLog() != "" {
		t.Errorf("el simulacro cambió algo: %v", d)
	}
	// mismas precondiciones: sin root se rechaza también en simulacro
	if _, err := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 1000 } }, "--dry-run", "connection", "apply", "--proposal", prop); err == nil {
		t.Error("el simulacro debe exigir root como la ejecución real")
	}
}

func TestApplyPoliticaV1SinCambiosYV2SinGrantsImplicitos(t *testing.T) {
	// v1
	f := newFx(t, "")
	f.base()
	pv1 := f.read("/etc/secure-executor/policy.json")
	prop, _, _ := f.propose("pg.json", pgArgs("pg-dev")...)
	sha := shaOf(f, prop)
	tm := &fakeTerm{answers: []string{"APPLY pg-dev " + sha[:8], pwRead, pwRead}}
	out, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	if f.read("/etc/secure-executor/policy.json") != pv1 {
		t.Error("la política v1 cambió")
	}
	// v2
	g := newFx(t, "")
	g.base()
	mustOK(t, "", func() error {
		o, e := g.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 0 }; e.SudoUID = "1000" }, "policy", "migrate-v2")
		_ = o
		return e
	}())
	pv2 := g.read("/etc/secure-executor/policy.json")
	prop2, _, _ := g.propose("pg.json", pgArgs("pg-dev")...)
	sha2 := shaOf(g, prop2)
	tm2 := &fakeTerm{answers: []string{"APPLY pg-dev " + sha2[:8], pwRead, pwRead}}
	out, err = g.ctlX("", asRoot(tm2), "connection", "apply", "--proposal", prop2)
	mustOK(t, out, err)
	if g.read("/etc/secure-executor/policy.json") != pv2 {
		t.Errorf("la política v2 cambió (grants implícitos):\n%s", g.read("/etc/secure-executor/policy.json"))
	}
	if !strings.Contains(g.read("/etc/secure-executor/policy.json"), `"connection_grants": []`) && !strings.Contains(g.read("/etc/secure-executor/policy.json"), `"connection_grants":[]`) {
		t.Error("connection_grants debía seguir vacío")
	}
}

// ---------- terminal real sobre un pty ----------

func openPTY(t *testing.T) (master *os.File, slavePath string) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip("sin /dev/ptmx:", err)
	}
	var n uint32
	if _, _, en := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); en != 0 {
		t.Fatal(en)
	}
	var unlock int32
	if _, _, en := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); en != 0 {
		t.Fatal(en)
	}
	t.Cleanup(func() { m.Close() })
	return m, fmt.Sprintf("/dev/pts/%d", n)
}

func TestTerminalRealSinEcoYRestauracion(t *testing.T) {
	m, slave := openPTY(t)
	tt, err := openTTY(slave)
	if err != nil {
		t.Fatal(err)
	}
	defer tt.Close()
	tf := tt.(*ttyFile)
	// lectura sin eco
	done := make(chan string, 1)
	go func() { s, _ := tt.ReadSecret("pw: "); done <- s }()
	time.Sleep(100 * time.Millisecond)
	st, _ := tcget(tf.f.Fd())
	if st.Lflag&syscall.ECHO != 0 {
		t.Error("el eco debía estar desactivado durante la lectura del secreto")
	}
	_, _ = m.WriteString(pwRead + "\n")
	select {
	case s := <-done:
		if s != pwRead {
			t.Errorf("secreto leído: %q", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no terminó")
	}
	st, _ = tcget(tf.f.Fd())
	if st.Lflag&syscall.ECHO == 0 {
		t.Error("el eco no se restauró")
	}
	buf := make([]byte, 4096)
	_ = m.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, _ := m.Read(buf)
	if strings.Contains(string(buf[:n]), pwRead) {
		t.Error("la contraseña se mostró en el terminal")
	}
	// línea normal con eco
	go func() { s, _ := tt.ReadLine("frase: "); done <- s }()
	time.Sleep(50 * time.Millisecond)
	_, _ = m.WriteString("APPLY x y\n")
	if s := <-done; s != "APPLY x y" {
		t.Errorf("línea: %q", s)
	}
	// interrupción durante el secreto: restaura el eco y falla sin devolver nada
	errc := make(chan error, 1)
	go func() { _, e := tt.ReadSecret("pw: "); errc <- e }()
	time.Sleep(100 * time.Millisecond)
	_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	select {
	case e := <-errc:
		if !errors.Is(e, errInterrupted) {
			t.Errorf("error: %v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("la interrupción no se atendió")
	}
	st, _ = tcget(tf.f.Fd())
	if st.Lflag&syscall.ECHO == 0 {
		t.Error("tras la interrupción el eco debía restaurarse")
	}
}

func TestTerminalRealRechazaLoQueNoEsTerminal(t *testing.T) {
	for _, p := range []string{"/dev/null", filepath.Join(t.TempDir(), "no-existe"), t.TempDir()} {
		if _, err := openTTY(p); err == nil {
			t.Errorf("%s: aceptado como terminal", p)
		}
	}
	reg := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(reg, []byte("x"), 0o600)
	if _, err := openTTY(reg); err == nil {
		t.Error("archivo regular aceptado como terminal")
	}
}

// Propuestas con hash VÁLIDO pero contenido no canónico o no admisible: cada control debe actuar por sí solo (no basta el hash).
func TestApplyRechazaPropuestasConHashValidoPeroInadmisibles(t *testing.T) {
	f := newFx(t, "")
	f.base()
	prop, _, _ := f.propose("pg.json", pgArgs("pg-dev")...)
	good, _ := os.ReadFile(prop)
	var env proposalEnvelope
	if err := strictDecode(good, &env); err != nil {
		t.Fatal(err)
	}
	canon := string(env.Proposal)
	wrap := func(raw string) []byte {
		return []byte(fmt.Sprintf(`{"format":%q,"sha256":%q,"proposal":%s}`+"\n", proposalFormat, sum(raw), raw))
	}
	r := func(old, new string) string {
		if !strings.Contains(canon, old) {
			t.Fatalf("patrón %q ausente en %s", old, canon)
		}
		return strings.Replace(canon, old, new, 1)
	}
	cases := map[string]string{
		"esquema-futuro":     r(`"schema_version":1`, `"schema_version":2`),
		"esquema-cero":       r(`"schema_version":1`, `"schema_version":0`),
		"con-espacios":       r(`"alias":"pg-dev"`, `"alias": "pg-dev"`),
		"clave-duplicada":    r(`"alias":"pg-dev"`, `"alias":"pg-dev","alias":"pg-otro"`),
		"orden-distinto":     `{"alias":"pg-dev",` + strings.TrimPrefix(canon, `{`),
		"espacio-en-usuario": r(`"ro_user"`, `"ro user"`),
		"control-en-host":    r(`db1.example.test`, `db1.example.test\u0007`),
		"newline-en-host":    r(`db1.example.test`, `db1.example.test\n`),
		"campo-desconocido":  r(`"alias":"pg-dev"`, `"alias":"pg-dev","enabled":true`),
		"produccion":         r(`"environment":"dev"`, `"environment":"prod"`),
	}
	before := f.state()
	for name, raw := range cases {
		p := filepath.Join(t.TempDir(), "p.json")
		_ = os.WriteFile(p, wrap(raw), 0o600)
		tm := &fakeTerm{answers: []string{"APPLY pg-dev " + sum(raw)[:8], pwRead, pwRead}}
		if o, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", p); err == nil {
			t.Errorf("%s: debía rechazarse\n%s", name, o)
		}
		if len(tm.prompts) != 0 {
			t.Errorf("%s: se pidieron datos antes de validar", name)
		}
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
}
