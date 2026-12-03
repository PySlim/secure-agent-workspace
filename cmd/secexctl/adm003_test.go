package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// ADM-003: change propose/apply (migración v2, grants, enable/disable) y endurecimiento de ADM-002.
// Raíz aislada, terminal simulado, credenciales y bases FICTICIAS.

func (f *fx) change(name string, args ...string) (string, string, error) {
	f.t.Helper()
	out := filepath.Join(f.t.TempDir(), name)
	full := append([]string{"change", "propose"}, args...)
	full = append(full, "--out", out)
	o, err := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 1000 } }, full...) // SIN root
	return out, o, err
}

func changeSha(f *fx, prop string) (*changeProposal, string) {
	b, err := os.ReadFile(prop)
	if err != nil {
		f.t.Fatal(err)
	}
	c, sha, err := parseChange(b)
	if err != nil {
		f.t.Fatal(err)
	}
	return c, sha
}

func phraseOf(c *changeProposal, sha string) string {
	return fmt.Sprintf("APPLY %s %s %s", c.Kind, c.target(), sha[:8])
}

// applyChange propone (sin root) y aplica con el terminal indicado; devuelve (salida, error, propuesta).
func (f *fx) applyChange(tm *fakeTerm, extra ...string) (string, error) {
	f.t.Helper()
	return f.ctlX("", asRoot(tm), append([]string{"change", "apply"}, extra...)...)
}

// doChange: proponer + confirmar con la frase correcta.
func (f *fx) doChange(args ...string) string {
	f.t.Helper()
	prop, o, err := f.change("c.json", args...)
	mustOK(f.t, o, err)
	c, sha := changeSha(f, prop)
	tm := &fakeTerm{answers: []string{phraseOf(c, sha)}}
	out, err := f.applyChange(tm, "--proposal", prop)
	mustOK(f.t, out, err)
	return out
}

type auditLine = map[string]any

func (f *fx) auditLines() []auditLine {
	var out []auditLine
	for _, l := range strings.Split(strings.TrimSpace(f.auditLog()), "\n") {
		if l == "" {
			continue
		}
		var m auditLine
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			f.t.Fatalf("auditoría no es JSON: %q", l)
		}
		out = append(out, m)
	}
	return out
}

func outcomes(ls []auditLine) string {
	var o []string
	for _, l := range ls {
		o = append(o, fmt.Sprint(l["outcome"]))
	}
	return strings.Join(o, ",")
}

// setupConn: base v1 + conexión PostgreSQL pg-dev creada por el flujo ADM-002.
func (f *fx) setupConn(alias string, extra ...string) {
	f.t.Helper()
	prop, _, err := f.propose(alias+".json", append(pgArgs(alias), extra...)...)
	if err != nil {
		f.t.Fatal(err)
	}
	sha := shaOf(f, prop)
	pws := []string{pwRead, pwRead}
	if strings.Contains(strings.Join(extra, " "), "--write-user") {
		pws = append(pws, pwWrite, pwWrite)
	}
	tm := &fakeTerm{answers: append([]string{"APPLY " + alias + " " + sha[:8]}, pws...)}
	out, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop)
	mustOK(f.t, out, err)
}

func TestFlujoCompletoProponerMigrarConcederHabilitarYDeshabilitar(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.startHealth()
	f.setupConn("pg-dev")
	pol1 := f.read("/etc/secure-executor/policy.json")
	r0 := f.called("systemctl restart")

	// consulta ANTES de migrar: ningún permiso posible
	out, err := f.ctlX("", nil, "policy", "show")
	mustOK(t, out, err)
	if !strings.Contains(out, "version 1") || !strings.Contains(out, "v1 policy: none possible") {
		t.Errorf("policy show v1:\n%s", out)
	}
	// conceder con v1 se rechaza
	prop, o, err := f.change("g.json", "grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "query")
	mustOK(t, o, err)
	c, sha := changeSha(f, prop)
	if _, err := f.applyChange(&fakeTerm{answers: []string{phraseOf(c, sha)}}, "--proposal", prop); err == nil || !strings.Contains(err.Error(), "needs v2") {
		t.Fatalf("conceder con política v1 debía rechazarse por la capa del cambio: %v", err)
	}
	if f.read("/etc/secure-executor/policy.json") != pol1 {
		t.Fatal("el rechazo cambió la política")
	}

	// 1) migrar
	f.doChange("migrate-v2")
	pol2 := f.read("/etc/secure-executor/policy.json")
	if err := policyMigrationPreserves([]byte(pol1), []byte(pol2)); err != nil {
		t.Fatalf("la migración no preserva: %v", err)
	}
	// 2) conceder
	f.doChange("grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "test,schemas,tables,columns,query")
	pol3 := f.read("/etc/secure-executor/policy.json")
	if !strings.Contains(pol3, `"connection": "pg-dev"`) || !strings.Contains(pol3, "pg.query") {
		t.Errorf("grants:\n%s", pol3)
	}
	if strings.Contains(pol3, `"pg.change.prepare"`) {
		t.Error("se concedió change sin pedirlo")
	}
	// 3) habilitar
	if strings.Contains(f.read("/etc/secure-executor/connections.json"), `"enabled": true`) {
		t.Fatal("la conexión no debía estar habilitada todavía")
	}
	f.doChange("enable", "--alias", "pg-dev")
	if !strings.Contains(f.read("/etc/secure-executor/connections.json"), `"enabled": true`) {
		t.Error("enable no habilitó")
	}
	// consulta de estado
	out, err = f.ctlX("", nil, "policy", "show")
	mustOK(t, out, err)
	if !strings.Contains(out, "version 2") || !strings.Contains(out, "claude-worker → pg-dev: db.test, db.schema.list, db.table.list, db.column.list, pg.query") {
		t.Errorf("policy show v2:\n%s", out)
	}
	// 4) deshabilitar
	f.doChange("disable", "--alias", "pg-dev")
	if strings.Contains(f.read("/etc/secure-executor/connections.json"), `"enabled": true`) {
		t.Error("disable no deshabilitó")
	}
	// ninguno reinició el servicio (sin --restart)
	if f.called("systemctl restart") != r0 {
		t.Error("alguna orden reinició el servicio sin --restart")
	}
	// auditoría: una línea started + applied por cada cambio, sin secretos
	ls := f.auditLines()
	if got := outcomes(ls); !strings.Contains(got, "started,applied,started,applied,started,applied,started,applied") {
		t.Errorf("secuencia de auditoría: %s", got)
	}
	noSecrets(t, "auditoría", f.auditLog())
	for _, l := range ls {
		if l["event"] == "change.apply" && l["proposal_sha256"] == nil {
			t.Error("falta proposal_sha256")
		}
	}
	// los permisos sobreviven al deshabilitar (se revocan por separado)
	if !strings.Contains(f.read("/etc/secure-executor/policy.json"), "pg.query") {
		t.Error("deshabilitar no debía tocar los permisos")
	}
}

func TestMigracionV2PreservaYEsPredecible(t *testing.T) {
	f := newFx(t, "")
	f.base()
	// límites personalizados: deben conservarse tal cual
	pol := f.read("/etc/secure-executor/policy.json")
	var m map[string]json.RawMessage
	_ = json.Unmarshal([]byte(pol), &m)
	m["limits"] = json.RawMessage(`{"pending_ttl_seconds":600,"max_pending_per_identity":7}`)
	nb, _ := json.MarshalIndent(m, "", "  ")
	f.write("/etc/secure-executor/policy.json", string(nb)+"\n", 0600)
	pol = f.read("/etc/secure-executor/policy.json")
	f.doChange("migrate-v2")
	after := f.read("/etc/secure-executor/policy.json")
	if err := policyMigrationPreserves([]byte(pol), []byte(after)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(after, `"pending_ttl_seconds": 600`) || !strings.Contains(after, `"max_pending_per_identity": 7`) {
		t.Error("se perdieron los límites personalizados")
	}
	// repetir: no-op seguro, sin respaldo nuevo, sin reinicio, sin pedir confirmación
	f.startHealth()
	before := f.state()
	nBackups := len(f.listBackups())
	r0 := f.called("systemctl")
	prop, o, err := f.change("m2.json", "migrate-v2")
	mustOK(t, o, err)
	tm := &fakeTerm{}
	out, err := f.applyChange(tm, "--proposal", prop, "--restart")
	mustOK(t, out, err)
	if len(tm.prompts) != 0 || !strings.Contains(out, "already v2") {
		t.Errorf("no-op:\n%s", out)
	}
	if d := diffState(before, f.state()); len(d) != 0 || f.called("systemctl") != r0 || len(f.listBackups()) != nBackups {
		t.Errorf("el no-op cambió algo: %v", d)
	}
	ls := f.auditLines()
	if last := ls[len(ls)-1]; last["outcome"] != "noop" {
		t.Errorf("auditoría del no-op: %v", last)
	}
}

func (f *fx) listBackups() []string {
	ents, _ := os.ReadDir(f.p("/var/backups/secure-executor"))
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestMigracionV2Rechazos(t *testing.T) {
	// ejecutable v0.2 (sin marcador v2)
	f := newFx(t, "")
	f.base()
	f.writeBytes(f.p("/usr/local/libexec/secure-executor"), elfBytes(hostMachine()), 0755)
	prop, _, _ := f.change("m.json", "migrate-v2")
	c, sha := changeSha(f, prop)
	before := f.state()
	if o, err := f.applyChange(&fakeTerm{answers: []string{phraseOf(c, sha)}}, "--proposal", prop); err == nil || !strings.Contains(o+err.Error(), "v0.2") {
		t.Errorf("ejecutable v0.2 debía rechazarse: %v", err)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	// versión futura / degradación
	g := newFx(t, "")
	g.base()
	pol := strings.Replace(g.read("/etc/secure-executor/policy.json"), `"version": 1`, `"version": 3`, 1)
	g.write("/etc/secure-executor/policy.json", pol, 0600)
	prop, _, _ = g.change("m.json", "migrate-v2")
	c, sha = changeSha(g, prop)
	if _, err := g.applyChange(&fakeTerm{answers: []string{phraseOf(c, sha)}}, "--proposal", prop); err == nil {
		t.Error("versión 3 debía rechazarse")
	}
	// política inexistente / ilegible
	h := newFx(t, "")
	h.base()
	_ = os.Remove(h.p("/etc/secure-executor/policy.json"))
	prop, _, _ = h.change("m.json", "migrate-v2")
	c, sha = changeSha(h, prop)
	if _, err := h.applyChange(&fakeTerm{answers: []string{phraseOf(c, sha)}}, "--proposal", prop); err == nil {
		t.Error("sin política debía fallar")
	}
	// sin instalar
	k := newFx(t, "")
	prop, _, _ = k.change("m.json", "migrate-v2")
	c, sha = changeSha(k, prop)
	if _, err := k.applyChange(&fakeTerm{answers: []string{phraseOf(c, sha)}}, "--proposal", prop); err == nil {
		t.Error("sin instalación debía fallar")
	}
	// una propuesta de migración no admite parámetros
	if _, _, err := h.change("x.json", "migrate-v2", "--alias", "x1"); err == nil {
		t.Error("migrate-v2 con --alias debía rechazarse")
	}
}

func TestGrantsConcederRevocarYValidaciones(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev", "--write-user", "rw_user")
	f.doChange("migrate-v2")
	pol0 := f.read("/etc/secure-executor/policy.json")

	// concesión de lectura: ningún aprobador recibe nada
	f.doChange("grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "query,tables")
	pol1 := f.read("/etc/secure-executor/policy.json")
	_ = pol0
	if _, ok := f.cgOf()["root→pg-dev"]; ok {
		t.Error("una concesión de lectura no debe tocar aprobaciones")
	}
	// repetir = no-op
	prop, _, _ := f.change("g2.json", "grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "query,tables")
	tm := &fakeTerm{}
	out, err := f.applyChange(tm, "--proposal", prop)
	mustOK(t, out, err)
	if len(tm.prompts) != 0 || f.read("/etc/secure-executor/policy.json") != pol1 || !strings.Contains(out, "no change") {
		t.Errorf("repetición no es no-op:\n%s", out)
	}
	// change en PostgreSQL con credencial de escritura: aprobación visible en la revisión y concedida al aprobador
	prop, _, _ = f.change("g3.json", "grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "change")
	c, sha := changeSha(f, prop)
	tm = &fakeTerm{answers: []string{phraseOf(c, sha)}}
	out, err = f.applyChange(tm, "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(tm.log.String(), "approval (operations.approve) for root") {
		t.Errorf("la revisión debe mostrar la aprobación implícita:\n%s", tm.log.String())
	}
	pol2 := f.read("/etc/secure-executor/policy.json")
	if got := f.cgOf()["root→pg-dev"]; len(got) != 1 || got[0] != "operations.approve" {
		t.Errorf("el aprobador debía recibir solo operations.approve sobre pg-dev: %v\n%s", got, pol2)
	}
	// el agente jamás tiene operations.approve
	var doc struct {
		CG []struct {
			Identity, Connection string
			Operations           []string
		} `json:"connection_grants"`
	}
	_ = json.Unmarshal([]byte(pol2), &doc)
	for _, g := range doc.CG {
		for _, o := range g.Operations {
			if g.Identity == "claude-worker" && o == "operations.approve" {
				t.Error("el agente recibió operations.approve")
			}
		}
	}
	// revocar change: se retira también la aprobación (ya nadie escribe)
	f.doChange("revoke", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "change")
	pol3 := f.read("/etc/secure-executor/policy.json")
	if _, ok := f.cgOf()["root→pg-dev"]; ok || strings.Contains(pol3, "pg.change.prepare") {
		t.Errorf("revocación incompleta:\n%s", pol3)
	}
	if !strings.Contains(pol3, "pg.query") {
		t.Error("la revocación quitó lo que no debía")
	}
	// revocar lo que no hay: no-op
	prop, _, _ = f.change("r2.json", "revoke", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "change")
	out, err = f.applyChange(&fakeTerm{}, "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(out, "no change") {
		t.Errorf("revocar algo inexistente:\n%s", out)
	}
	// revocar todo deja connection_grants vacío (v2 se conserva)
	f.doChange("revoke", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "query,tables")
	if p := f.read("/etc/secure-executor/policy.json"); !strings.Contains(p, `"connection_grants": []`) || !strings.Contains(p, `"version": 2`) {
		t.Errorf("tras revocar todo:\n%s", p)
	}
}

func TestGrantsDenegaciones(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev")
	// Oracle de solo lectura y una conexión de producción creada por la vía heredada (deshabilitada)
	prop, _, _ := f.propose("o.json", "--alias", "ora-dev", "--engine", "oracle", "--project", "demo", "--env", "dev", "--host", "o.example.test", "--port", "2484", "--service-name", "S", "--read-user", "RO", "--tls-mode", "disable")
	_ = prop
	mustOK(t, "", func() error {
		_, e := f.ctl("connection", "add", "--alias", "ora-dev", "--engine", "oracle", "--project", "demo", "--env", "dev", "--host", "localhost", "--port", "1521", "--service-name", "S", "--read-user", "RO", "--read-password-file", f.src2("opw", pwRead), "--tls-mode", "disable")
		return e
	}())
	mustOK(t, "", func() error {
		_, e := f.ctl("connection", "add", "--alias", "pg-prod", "--engine", "postgresql", "--project", "demo", "--env", "prod", "--host", "p.example.test", "--port", "5432", "--database", "app", "--read-user", "ro", "--read-password-file", f.src2("ppw", pwRead))
		return e
	}())
	f.doChange("migrate-v2")
	type tc struct {
		name string
		args []string
		msg  string
	}
	cases := []tc{
		{"alias-inexistente", []string{"grant", "--alias", "no-existe", "--identity", "claude-worker", "--ops", "query"}, "does not exist"},
		{"identidad-inexistente", []string{"grant", "--alias", "pg-dev", "--identity", "fantasma", "--ops", "query"}, "is not in the policy"},
		{"aprobador-no-es-agente", []string{"grant", "--alias", "pg-dev", "--identity", "root", "--ops", "query"}, "is not an agent"},
		{"oracle-escritura", []string{"grant", "--alias", "ora-dev", "--identity", "claude-worker", "--ops", "change"}, "only applies to PostgreSQL"},
		{"pg-sin-credencial-escritura", []string{"grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "change"}, "write credential"},
		{"produccion", []string{"grant", "--alias", "pg-prod", "--identity", "claude-worker", "--ops", "query"}, "production blocked"},
		{"produccion-escritura", []string{"grant", "--alias", "pg-prod", "--identity", "claude-worker", "--ops", "change"}, "production blocked"},
	}
	before := f.state()
	for _, c := range cases {
		prop, o, err := f.change(c.name+".json", c.args...)
		if err != nil {
			t.Fatalf("%s: la propuesta (solo forma) debía generarse: %v\n%s", c.name, err, o)
		}
		cp, sha := changeSha(f, prop)
		tm := &fakeTerm{answers: []string{phraseOf(cp, sha)}}
		out, err := f.applyChange(tm, "--proposal", prop)
		if err == nil {
			t.Errorf("%s: debía rechazarse\n%s", c.name, out)
		} else if !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: rechazado por otra causa (esperaba %q): %v", c.name, c.msg, err)
		}
		if len(tm.prompts) != 0 {
			t.Errorf("%s: se pidió confirmación antes de validar contra el estado", c.name)
		}
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("las denegaciones dejaron cambios: %v", d)
	}
	// rechazos ya en la propuesta (sin root, sin estado)
	bad := map[string][]string{
		"approve":          {"grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "operations.approve"},
		"approve-corto":    {"grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "approve"},
		"comodin":          {"grant", "--alias", "*", "--identity", "claude-worker", "--ops", "query"},
		"sin-alias":        {"grant", "--identity", "claude-worker", "--ops", "query"},
		"sin-identidad":    {"grant", "--alias", "pg-dev", "--ops", "query"},
		"sin-ops":          {"grant", "--alias", "pg-dev", "--identity", "claude-worker"},
		"ops-repetidas":    {"grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "query,query"},
		"ops-vacias":       {"grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "query,"},
		"enable-con-ident": {"enable", "--alias", "pg-dev", "--identity", "claude-worker"},
	}
	for name, a := range bad {
		if _, _, err := f.change(name+".json", a...); err == nil {
			t.Errorf("%s: la propuesta debía rechazarse", name)
		}
	}
}

func TestHabilitarDeshabilitarRechazosYNoOps(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.startHealth()
	f.setupConn("pg-dev")
	mustOK(t, "", func() error {
		_, e := f.ctl("connection", "add", "--alias", "pg-prod", "--engine", "postgresql", "--project", "demo", "--env", "prod", "--host", "p.example.test", "--port", "5432", "--database", "app", "--read-user", "ro", "--read-password-file", f.src2("ppw", pwRead))
		return e
	}())
	// producción: jamás
	prop, _, _ := f.change("e.json", "enable", "--alias", "pg-prod")
	c, sha := changeSha(f, prop)
	before := f.state()
	tm := &fakeTerm{answers: []string{phraseOf(c, sha)}}
	if _, err := f.applyChange(tm, "--proposal", prop); err == nil || len(tm.prompts) != 0 || !strings.Contains(err.Error(), "production blocked") {
		t.Errorf("habilitar producción debía rechazarse (capa del cambio) sin pedir confirmación: %v", err)
	}
	// alias inexistente
	prop, _, _ = f.change("e2.json", "enable", "--alias", "no-existe")
	c, sha = changeSha(f, prop)
	if _, err := f.applyChange(&fakeTerm{answers: []string{phraseOf(c, sha)}}, "--proposal", prop); err == nil {
		t.Error("alias inexistente debía rechazarse")
	}
	// sin material: se rechaza antes de pedir confirmación
	_ = os.Remove(f.p("/etc/secure-executor/credentials/db_pg_dev_read"))
	prop, _, _ = f.change("e3.json", "enable", "--alias", "pg-dev")
	c, sha = changeSha(f, prop)
	tm = &fakeTerm{answers: []string{phraseOf(c, sha)}}
	if _, err := f.applyChange(tm, "--proposal", prop); err == nil || len(tm.prompts) != 0 {
		t.Error("enable sin material debía rechazarse")
	}
	f.write("/etc/secure-executor/credentials/db_pg_dev_read", pwRead+"\n", 0600)
	before = f.state()
	// deshabilitar lo ya deshabilitado: no-op sin reinicio
	prop, _, _ = f.change("d.json", "disable", "--alias", "pg-dev")
	r0 := f.called("systemctl")
	tm = &fakeTerm{}
	out, err := f.applyChange(tm, "--proposal", prop, "--restart")
	mustOK(t, out, err)
	if len(tm.prompts) != 0 || f.called("systemctl") != r0 || !strings.Contains(out, "no change") {
		t.Errorf("no-op:\n%s", out)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	// habilitar con --restart sí reinicia; repetir es no-op
	f.doChangeRestart("enable", "--alias", "pg-dev")
	if f.called("systemctl restart") == 0 {
		t.Error("--restart debía reiniciar")
	}
	prop, _, _ = f.change("e4.json", "enable", "--alias", "pg-dev")
	r1 := f.called("systemctl")
	out, err = f.applyChange(&fakeTerm{}, "--proposal", prop, "--restart")
	mustOK(t, out, err)
	if f.called("systemctl") != r1 {
		t.Error("el no-op reinició")
	}
}

func (f *fx) doChangeRestart(args ...string) {
	f.t.Helper()
	prop, o, err := f.change("cr.json", args...)
	mustOK(f.t, o, err)
	c, sha := changeSha(f, prop)
	out, err := f.applyChange(&fakeTerm{answers: []string{phraseOf(c, sha)}}, "--proposal", prop, "--restart")
	mustOK(f.t, out, err)
}

func TestChangeAdversarias(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev")
	propM, _, _ := f.change("m.json", "migrate-v2")
	cm, shaM := changeSha(f, propM)
	propE, _, _ := f.change("e.json", "enable", "--alias", "pg-dev")
	ce, shaE := changeSha(f, propE)
	before := f.state()
	r0 := f.called("systemctl")
	type tc struct {
		name    string
		prop    string
		answers []string
		out     string
	}
	cases := []tc{
		{"vacia", propM, []string{""}, "cancelled"},
		{"cancelar", propM, []string{"cancelar"}, "cancelled"},
		{"eof", propM, nil, "cancelled"},
		{"frase-de-otra-operacion", propM, []string{phraseOf(ce, shaE)}, "cancelled"},
		{"frase-de-otro-tipo-mismo-hash", propM, []string{"APPLY connection.enable - " + shaM[:8]}, "cancelled"},
		{"sin-hash", propM, []string{"APPLY " + cm.Kind + " -"}, "cancelled"},
		{"frase-con-hash-largo", propM, []string{phraseOf(cm, shaM) + "0"}, "cancelled"},
	}
	for _, c := range cases {
		if o, err := f.applyChange(&fakeTerm{answers: c.answers}, "--proposal", c.prop); err == nil {
			t.Errorf("%s: debía cancelarse\n%s", c.name, o)
		}
	}
	// un hash de la propuesta A no sirve para B aunque se cambie el tipo en la frase
	if d := diffState(before, f.state()); len(d) != 0 || f.called("systemctl") != r0 {
		t.Errorf("cancelaciones con efectos: %v", d)
	}
	ls := f.auditLines()
	n := 0
	for _, l := range ls {
		if l["event"] == "change.apply" && l["outcome"] == "cancelled" {
			n++
		}
		if l["outcome"] == "started" && l["event"] == "change.apply" {
			t.Error("una cancelación no debe registrar «started»")
		}
	}
	if n != len(cases) {
		t.Errorf("cancelaciones auditadas: %d de %d\n%s", n, len(cases), f.auditLog())
	}
	// propuesta manipulada
	good, _ := os.ReadFile(propE)
	for name, b := range map[string]string{
		"alias":  strings.Replace(string(good), "pg-dev", "pg-evil", 1),
		"kind":   strings.Replace(string(good), "connection.enable", "connection.disable", 1),
		"extra":  strings.Replace(string(good), `"alias":"pg-dev"`, `"alias":"pg-dev","grant":["query"]`, 1),
		"vacia":  "",
		"ajena":  strings.Replace(string(good), changeFormat, proposalFormat, 1),
		"basura": "{}",
	} {
		p := filepath.Join(t.TempDir(), "x.json")
		_ = os.WriteFile(p, []byte(b), 0o600)
		tm := &fakeTerm{answers: []string{phraseOf(ce, shaE)}}
		if _, err := f.applyChange(tm, "--proposal", p); err == nil || len(tm.prompts) != 0 {
			t.Errorf("%s: propuesta manipulada aceptada", name)
		}
	}
	// una propuesta de conexión (ADM-002) no se acepta como cambio, ni al revés
	pc, _, _ := f.propose("pc.json", pgArgs("pg-x")...)
	if _, err := f.applyChange(&fakeTerm{}, "--proposal", pc); err == nil {
		t.Error("change apply aceptó una propuesta de conexión")
	}
	if _, err := f.ctlX("", asRoot(&fakeTerm{}), "connection", "apply", "--proposal", propE); err == nil {
		t.Error("connection apply aceptó una propuesta de cambio")
	}
	// hash válido con contenido no canónico / campos ajenos
	var env proposalEnvelope
	_ = strictDecode(good, &env)
	for name, raw := range map[string]string{
		"espacios":           strings.Replace(string(env.Proposal), `"kind":`, `"kind": `, 1),
		"duplicada":          strings.Replace(string(env.Proposal), `"alias":"pg-dev"`, `"alias":"pg-dev","alias":"otro"`, 1),
		"esquema":            strings.Replace(string(env.Proposal), `"schema_version":1`, `"schema_version":9`, 1),
		"conceder-en-enable": strings.Replace(string(env.Proposal), `"alias":"pg-dev"`, `"alias":"pg-dev","identity":"claude-worker"`, 1),
	} {
		p := filepath.Join(t.TempDir(), "x.json")
		_ = os.WriteFile(p, []byte(fmt.Sprintf(`{"format":%q,"sha256":%q,"proposal":%s}`+"\n", changeFormat, sum(raw), raw)), 0o600)
		if _, err := f.applyChange(&fakeTerm{answers: []string{"APPLY connection.enable pg-dev " + sum(raw)[:8]}}, "--proposal", p); err == nil {
			t.Errorf("%s: aceptada", name)
		}
	}
	// repetición tras aplicar: la misma propuesta aplicada dos veces → la segunda es no-op
	out, err := f.applyChange(&fakeTerm{answers: []string{phraseOf(cm, shaM)}}, "--proposal", propM)
	mustOK(t, out, err)
	tm := &fakeTerm{answers: []string{phraseOf(cm, shaM)}}
	out, err = f.applyChange(tm, "--proposal", propM)
	mustOK(t, out, err)
	if len(tm.prompts) != 0 || !strings.Contains(out, "already v2") {
		t.Errorf("repetición:\n%s", out)
	}
}

func TestChangeAuditoriaNoDisponibleNoAplicaNada(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev")
	prop, _, _ := f.change("m.json", "migrate-v2")
	c, sha := changeSha(f, prop)
	// el registro de auditoría no es escribible (hay un directorio donde debería estar el archivo)
	_ = os.Remove(f.p("/var/backups/secure-executor/" + auditFile))
	if err := os.MkdirAll(f.p("/var/backups/secure-executor/"+auditFile), 0o700); err != nil {
		t.Fatal(err)
	}
	before := f.state()
	tm := &fakeTerm{answers: []string{phraseOf(c, sha)}}
	out, err := f.applyChange(tm, "--proposal", prop)
	if err == nil || !strings.Contains(err.Error(), "audit unavailable") {
		t.Fatalf("debía fallar por auditoría: %v\n%s", err, out)
	}
	if len(tm.prompts) != 0 {
		t.Error("se pidió confirmación sin auditoría disponible")
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	// lo mismo para connection apply (ADM-002)
	pc, _, _ := f.propose("pc.json", pgArgs("pg-otro")...)
	tm2 := &fakeTerm{}
	if _, err := f.ctlX("", asRoot(tm2), "connection", "apply", "--proposal", pc); err == nil || !strings.Contains(err.Error(), "audit unavailable") {
		t.Errorf("connection apply sin auditoría: %v", err)
	}
	if len(tm2.prompts) != 0 {
		t.Error("connection apply pidió datos sin auditoría")
	}
}

func TestChangeFalloDeEscrituraRestauraYSeAudita(t *testing.T) {
	for _, point := range []string{"after-config"} {
		f := newFx(t, "")
		f.base()
		f.startHealth()
		f.setupConn("pg-dev")
		prop, _, _ := f.change("m.json", "migrate-v2")
		c, sha := changeSha(f, prop)
		before := f.state()
		f.t.Setenv("SECEXCTL_TEST_FAIL", point)
		tm := &fakeTerm{answers: []string{phraseOf(c, sha)}}
		out, err := f.applyChange(tm, "--proposal", prop)
		os.Unsetenv("SECEXCTL_TEST_FAIL")
		if err == nil {
			t.Fatalf("%s: debía fallar\n%s", point, out)
		}
		if d := diffState(before, f.state()); len(d) != 0 {
			t.Errorf("%s: estado no restaurado: %v", point, d)
		}
		ls := f.auditLines()
		if got := outcomes(ls); !strings.HasSuffix(got, "started,failed") {
			t.Errorf("%s: auditoría %s", point, got)
		}
		ents, _ := os.ReadDir(f.p("/etc/secure-executor"))
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".secexctl-tmp") {
				t.Errorf("temporal residual %s", e.Name())
			}
		}
	}
}

func TestChangeEstadoCambiaDuranteLaRevision(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev")
	f.doChange("migrate-v2")
	f.doChange("grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "query")
	prop, _, _ := f.change("r.json", "revoke", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "query")
	c, sha := changeSha(f, prop)
	tm := &fakeTerm{answers: []string{phraseOf(c, sha)}}
	// mientras el operador «revisa», otro proceso concede otra operación
	hook := &lineHookTerm{fakeTerm: tm, onLine: func() {
		pol := f.read("/etc/secure-executor/policy.json")
		f.write("/etc/secure-executor/policy.json", strings.Replace(pol, `"pg.query"`, `"pg.query",
        "db.test"`, 1), 0600)
	}}
	before := f.read("/etc/secure-executor/policy.json")
	_, err := f.ctlX("", func(e *Env) { asRoot(tm)(e); e.OpenTerm = func() (terminal, error) { return hook, nil } }, "change", "apply", "--proposal", prop)
	if err == nil || !strings.Contains(err.Error(), "changed during the review") {
		t.Fatalf("debía detectar el cambio de estado: %v", err)
	}
	after := f.read("/etc/secure-executor/policy.json")
	if after == before || !strings.Contains(after, "db.test") || !strings.Contains(after, "pg.query") {
		t.Error("el cambio externo debía conservarse y la revocación revisada NO aplicarse")
	}
	if got := outcomes(f.auditLines()); !strings.HasSuffix(got, "started,failed") {
		t.Errorf("auditoría: %s", got)
	}
}

type lineHookTerm struct {
	*fakeTerm
	onLine func()
}

func (l *lineHookTerm) ReadLine(p string) (string, error) {
	l.onLine()
	return l.fakeTerm.ReadLine(p)
}

func TestChangeSinTerminalSinRootDryRunYArchivoProtegido(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev")
	prop, _, _ := f.change("m.json", "migrate-v2")
	c, sha := changeSha(f, prop)
	before := f.state()
	if _, err := f.ctlX("", asRoot(nil), "change", "apply", "--proposal", prop); err == nil {
		t.Error("sin terminal debía fallar")
	}
	if _, err := f.ctlX("", func(e *Env) {
		asRoot(&fakeTerm{answers: []string{phraseOf(c, sha)}})(e)
		e.EUID = func() int { return 1000 }
	}, "change", "apply", "--proposal", prop); err == nil {
		t.Error("sin root debía fallar")
	}
	// simulacro
	out, err := f.ctlX("", asRoot(nil), "--dry-run", "change", "apply", "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(out, "ADMINISTRATIVE CHANGE REVIEW") || !strings.Contains(out, "nothing was changed") {
		t.Errorf("dry-run:\n%s", out)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	// archivo protegido inaccesible
	if os.Geteuid() != 0 {
		_ = os.Chmod(f.p("/etc/secure-executor/policy.json"), 0)
		tm := &fakeTerm{answers: []string{phraseOf(c, sha)}}
		if _, err := f.applyChange(tm, "--proposal", prop); err == nil {
			t.Error("política inaccesible debía fallar")
		}
		if len(tm.prompts) != 0 {
			t.Error("se pidió confirmación sin poder leer la política")
		}
		_ = os.Chmod(f.p("/etc/secure-executor/policy.json"), 0o600)
	}
	// enlace simbólico y directorio como propuesta
	ln := filepath.Join(t.TempDir(), "ln.json")
	_ = os.Symlink(prop, ln)
	if _, err := f.applyChange(&fakeTerm{answers: []string{phraseOf(c, sha)}}, "--proposal", ln); err == nil {
		t.Error("siguió un enlace simbólico")
	}
	// propose: no sobrescribe, sin --out
	if _, err := f.ctlX("", nil, "change", "propose", "migrate-v2", "--out", prop); err == nil {
		t.Error("sobrescribió")
	}
	if _, err := f.ctlX("", nil, "change", "propose", "migrate-v2"); err == nil {
		t.Error("sin --out")
	}
	if _, err := f.ctlX("", nil, "change", "propose", "otra-cosa", "--out", filepath.Join(t.TempDir(), "x")); err == nil {
		t.Error("tipo desconocido")
	}
}

func TestRequireAdminHeredadoSigueDenegandoYChangeEsOtraVia(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev")
	worker, _ := newEnvAt(f).user("claude-worker")
	agentSudo := func(e *Env) {
		e.EnforceAdmin = true
		e.EUID = func() int { return 0 }
		e.SudoUID = fmt.Sprint(worker.UID)
	}
	before := f.state()
	for _, a := range [][]string{{"policy", "migrate-v2"}, {"connection", "enable", "--alias", "pg-dev"}, {"connection", "disable", "--alias", "pg-dev"}} {
		if _, err := f.ctlX("", agentSudo, a...); err == nil {
			t.Errorf("%v debía seguir denegado por la vía heredada", a)
		}
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	// la vía interactiva exige root + terminal y registra la identidad reportada
	prop, _, _ := f.change("m.json", "migrate-v2")
	c, sha := changeSha(f, prop)
	tm := &fakeTerm{answers: []string{phraseOf(c, sha)}}
	out, err := f.ctlX("", func(e *Env) { asRoot(tm)(e); e.SudoUID = fmt.Sprint(worker.UID) }, "change", "apply", "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(f.auditLog(), fmt.Sprintf(`"reported_sudo_uid":"%d"`, worker.UID)) {
		t.Error("identidad reportada sin auditar")
	}
}

func TestEndurecimientoADM002EnlacesRutasAuditoriaYConfirmaciones(t *testing.T) {
	f := newFx(t, "")
	f.base()
	// rutas de material
	real := f.src2("ca.pem", pemCrt)
	dir := filepath.Dir(real)
	linkDir := filepath.Join(t.TempDir(), "dirlink")
	_ = os.Symlink(dir, linkDir)
	linkFile := filepath.Join(dir, "ca-link.pem")
	_ = os.Symlink(real, linkFile)
	for name, p := range map[string]string{
		"relativa": "ca.pem", "con-punto-punto": dir + "/../" + filepath.Base(dir) + "/ca.pem", "enlace-final": linkFile,
		"enlace-en-el-camino": filepath.Join(linkDir, "ca.pem"), "vacia": "", "directorio-final-slash": dir + "/",
	} {
		if err := safeMaterialPath(p); err == nil {
			t.Errorf("%s: ruta aceptada", name)
		}
	}
	if err := safeMaterialPath(real); err != nil {
		t.Errorf("ruta legítima rechazada: %v", err)
	}
	// connection apply con una ruta de CA no segura: se rechaza sin cambios y se audita
	prop, _, _ := f.propose("ca.json", append(pgArgs("pg-ca"), "--with-ca")...)
	sha := shaOf(f, prop)
	before := f.state()
	for name, p := range map[string]string{"relativa": "ca.pem", "enlace": linkFile} {
		tm := &fakeTerm{answers: []string{"APPLY pg-ca " + sha[:8], pwRead, pwRead, p}}
		if _, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop); err == nil {
			t.Errorf("%s: ruta de CA insegura aceptada", name)
		}
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	// confirmaciones no reutilizables entre propuestas de conexión
	prop2, _, _ := f.propose("otra.json", append(pgArgs("pg-otra"), "--with-ca")...)
	sha2 := shaOf(f, prop2)
	tm := &fakeTerm{answers: []string{"APPLY pg-ca " + sha[:8], pwRead, pwRead}}
	if _, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop2); err == nil || len(tm.prompts) != 1 {
		t.Errorf("la frase de otra propuesta fue aceptada (prompts=%d)", len(tm.prompts))
	}
	_ = sha2
	// auditoría de cancelación y de fallo en connection apply
	ls := f.auditLines()
	if got := outcomes(ls); !strings.Contains(got, "cancelled") {
		t.Errorf("sin auditoría de cancelación: %s", got)
	}
	// sin secretos en la auditoría
	noSecrets(t, "auditoría", f.auditLog())
	// secuencia started→applied en una aplicación correcta
	f.setupConn("pg-dev")
	got := outcomes(f.auditLines())
	if !strings.HasSuffix(got, "started,applied") {
		t.Errorf("secuencia: %s", got)
	}
}

func TestEndurecimientoProcesoNoVolcable(t *testing.T) {
	_, _, _ = syscallPrctl(4, 1) // otras pruebas ya invocaron hardenProcess: se parte de «volcable»
	if !isDumpable() {
		t.Skip("no se puede restablecer el estado volcable")
	}
	hardenProcess()
	defer func() { _, _, _ = syscallPrctl(4, 1) }()
	if isDumpable() {
		t.Error("hardenProcess debía desactivar los volcados")
	}
}

func syscallPrctl(opt, arg uintptr) (uintptr, uintptr, syscall.Errno) {
	return syscall.RawSyscall(syscall.SYS_PRCTL, opt, arg, 0)
}

// cgOf devuelve connection_grants como "identidad→conexión" → operaciones.
func (f *fx) cgOf() map[string][]string {
	f.t.Helper()
	var doc struct {
		CG []struct {
			Identity, Connection string
			Operations           []string
		} `json:"connection_grants"`
	}
	if err := json.Unmarshal([]byte(f.read("/etc/secure-executor/policy.json")), &doc); err != nil {
		f.t.Fatal(err)
	}
	out := map[string][]string{}
	for _, g := range doc.CG {
		out[g.Identity+"→"+g.Connection] = g.Operations
	}
	return out
}

func TestPolicyMigrationPreservesDirecto(t *testing.T) {
	old := `{"version":1,"identities":[{"name":"a","uid":1,"role":"agent"}],"grants":[{"identity":"a","account":"x","operations":["templates.list"]}],"limits":{"retention_hours":5}}`
	good := `{"version":2,"identities":[{"name":"a","uid":1,"role":"agent"}],"grants":[{"identity":"a","account":"x","operations":["templates.list"]}],"limits":{"retention_hours":5},"connection_grants":[]}`
	if err := policyMigrationPreserves([]byte(old), []byte(good)); err != nil {
		t.Fatalf("caso válido: %v", err)
	}
	bad := map[string]string{
		"pierde-identidades": `{"version":2,"identities":[],"grants":[{"identity":"a","account":"x","operations":["templates.list"]}],"limits":{"retention_hours":5},"connection_grants":[]}`,
		"cambia-permisos":    `{"version":2,"identities":[{"name":"a","uid":1,"role":"agent"}],"grants":[{"identity":"a","account":"x","operations":["templates.list","templates.create"]}],"limits":{"retention_hours":5},"connection_grants":[]}`,
		"pierde-limites":     `{"version":2,"identities":[{"name":"a","uid":1,"role":"agent"}],"grants":[{"identity":"a","account":"x","operations":["templates.list"]}],"connection_grants":[]}`,
		"concede":            `{"version":2,"identities":[{"name":"a","uid":1,"role":"agent"}],"grants":[{"identity":"a","account":"x","operations":["templates.list"]}],"limits":{"retention_hours":5},"connection_grants":[{"identity":"a","connection":"c","operations":["db.test"]}]}`,
		"sin-grants-vacio":   `{"version":2,"identities":[{"name":"a","uid":1,"role":"agent"}],"grants":[{"identity":"a","account":"x","operations":["templates.list"]}],"limits":{"retention_hours":5}}`,
		"version-3":          `{"version":3,"identities":[{"name":"a","uid":1,"role":"agent"}],"grants":[{"identity":"a","account":"x","operations":["templates.list"]}],"limits":{"retention_hours":5},"connection_grants":[]}`,
		"campo-nuevo":        `{"version":2,"identities":[{"name":"a","uid":1,"role":"agent"}],"grants":[{"identity":"a","account":"x","operations":["templates.list"]}],"limits":{"retention_hours":5},"connection_grants":[],"extra":1}`,
		"degrada":            `{"version":1,"identities":[{"name":"a","uid":1,"role":"agent"}],"grants":[{"identity":"a","account":"x","operations":["templates.list"]}],"limits":{"retention_hours":5},"connection_grants":[]}`,
	}
	for name, nb := range bad {
		if err := policyMigrationPreserves([]byte(old), []byte(nb)); err == nil {
			t.Errorf("%s: debía rechazarse", name)
		}
	}
	// el espacio en blanco no cuenta como cambio
	if err := policyMigrationPreserves([]byte(old), []byte(strings.ReplaceAll(good, ",", ",\n  "))); err != nil {
		t.Errorf("el formato no debe importar: %v", err)
	}
}

func TestConnRevokeYDropApprovalsDirectos(t *testing.T) {
	cg := []polConnGrant{
		{"ag1", "c1", []string{"pg.query", "pg.change.prepare"}},
		{"ag2", "c1", []string{"pg.change.prepare"}},
		{"root", "c1", []string{"operations.approve"}},
		{"ag1", "c2", []string{"pg.query"}},
	}
	mk := func() *policy {
		c := append([]polConnGrant{}, cg...)
		p := &policy{Version: 2, ConnectionGrants: &c, Identities: []polIdentity{{"ag1", 1, "agent"}, {"ag2", 2, "agent"}, {"root", 0, "approver"}}}
		return p
	}
	// revocar solo lo pedido
	p := mk()
	if got := p.connRevoke("ag1", "c1", []string{"pg.change.prepare"}); len(got) != 1 || got[0] != "pg.change.prepare" {
		t.Errorf("removed=%v", got)
	}
	if j := p.connGrantsJSON(); !strings.Contains(j, `"pg.query"`) || !strings.Contains(j, `"ag2"`) || !strings.Contains(j, `"c2"`) {
		t.Errorf("revocó de más: %s", j)
	}
	// ag2 conserva escritura sobre c1: la aprobación NO se retira
	if gone := p.dropApprovals("c1"); len(gone) != 0 {
		t.Errorf("se retiró la aprobación aunque ag2 sigue escribiendo: %v", gone)
	}
	// cuando ya nadie escribe, sí
	p.connRevoke("ag2", "c1", []string{"pg.change.prepare"})
	if gone := p.dropApprovals("c1"); len(gone) != 1 || gone[0] != "root" {
		t.Errorf("debía retirarse la aprobación de root: %v", gone)
	}
	if strings.Contains(p.connGrantsJSON(), "operations.approve") {
		t.Error("quedó la aprobación")
	}
	// revocar lo inexistente no cambia nada
	q := mk()
	b := q.connGrantsJSON()
	if got := q.connRevoke("ag1", "c9", []string{"pg.query"}); len(got) != 0 || q.connGrantsJSON() != b {
		t.Error("revocar lo inexistente cambió algo")
	}
}

func TestChangeValidateDirecto(t *testing.T) {
	ok := changeProposal{SchemaVersion: 1, Kind: kindGrants, Alias: "pg-dev", Identity: "a", Grant: []string{"query"}}
	if err := ok.validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]changeProposal{
		"conceder-y-revocar": {SchemaVersion: 1, Kind: kindGrants, Alias: "pg-dev", Identity: "a", Grant: []string{"query"}, Revoke: []string{"test"}},
		"ninguna":            {SchemaVersion: 1, Kind: kindGrants, Alias: "pg-dev", Identity: "a"},
		"approve":            {SchemaVersion: 1, Kind: kindGrants, Alias: "pg-dev", Identity: "a", Grant: []string{"operations.approve"}},
		"kind":               {SchemaVersion: 1, Kind: "otro"},
		"migrate-con-alias":  {SchemaVersion: 1, Kind: kindMigrate, Alias: "pg-dev"},
		"enable-con-grant":   {SchemaVersion: 1, Kind: kindEnable, Alias: "pg-dev", Grant: []string{"query"}},
		"esquema":            {SchemaVersion: 2, Kind: kindMigrate},
	}
	for n, c := range bad {
		if err := c.validate(); err == nil {
			t.Errorf("%s: debía rechazarse", n)
		}
	}
}

func TestChangeUnaSeñalDuranteLaEscrituraNoDejaEstadoAMedias(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.startHealth()
	f.setupConn("pg-dev")
	prop, _, _ := f.change("m.json", "migrate-v2")
	c, sha := changeSha(f, prop)
	tm := &fakeTerm{answers: []string{phraseOf(c, sha)}}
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
	out, err := f.ctlX("", mod, "change", "apply", "--proposal", prop, "--restart")
	if !sent {
		t.Fatal("no se envió la señal")
	}
	mustOK(t, out, err)
	if !strings.Contains(out, "a signal") || !strings.Contains(f.read("/etc/secure-executor/policy.json"), `"version": 2`) {
		t.Errorf("la operación debía terminar:\n%s", out)
	}
}

func TestApplyRutaDeMaterialConEnlaceEnElCaminoSeRechaza(t *testing.T) {
	f := newFx(t, "")
	f.base()
	real := f.src2("ca.pem", pemCrt)
	linkDir := filepath.Join(t.TempDir(), "dirlink")
	_ = os.Symlink(filepath.Dir(real), linkDir)
	prop, _, _ := f.propose("ca.json", append(pgArgs("pg-ca"), "--with-ca")...)
	sha := shaOf(f, prop)
	before := f.state()
	tm := &fakeTerm{answers: []string{"APPLY pg-ca " + sha[:8], pwRead, pwRead, filepath.Join(linkDir, "ca.pem")}}
	_, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop)
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("debía rechazarse por el enlace en el camino: %v", err)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	// la ruta real, sin enlaces, sí funciona
	tm = &fakeTerm{answers: []string{"APPLY pg-ca " + sha[:8], pwRead, pwRead, real}}
	out, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
}

// Capa subyacente que hace equivalentes a las mutaciones C02/C05 (defensa en profundidad): el analizador de la política
// ya rechaza una versión desconocida y connection_grants en una política v1.
func TestAnalizadorDePoliticaRechazaV3YV1ConConnectionGrants(t *testing.T) {
	f := newFx(t, "")
	f.base()
	pol := f.read("/etc/secure-executor/policy.json")
	for name, bad := range map[string]string{
		"v3":            strings.Replace(pol, `"version": 1`, `"version": 3`, 1),
		"v1-con-grants": strings.Replace(pol, `"version": 1,`, `"version": 1, "connection_grants": [],`, 1),
	} {
		f.write("/etc/secure-executor/policy.json", bad, 0600)
		if _, err := newEnvAt(f).loadPolicy(); err == nil {
			t.Errorf("%s: el analizador debía rechazarla", name)
		}
	}
}
