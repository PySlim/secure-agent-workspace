package main

// SECEX-IDENTITY-001: registro y retirada de agentes en MODO DIRECTO (usuario existente) con el flujo propose/apply.
// Raíz aislada, terminal simulado, credenciales FICTICIAS. El usuario «slim» (uid 1000, wheel y docker) del fixture
// representa la cuenta personal del operador.

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"example.com/secure-executor/internal/auth"
)

// doDirect: propone (sin root) y aplica con la frase COMPLETA (incluido NO-ISOLATION cuando corresponde).
func (f *fx) doDirect(args ...string) string {
	f.t.Helper()
	prop, o, err := f.change("d.json", args...)
	mustOK(f.t, o, err)
	c, sha := changeSha(f, prop)
	out, err := f.applyChange(&fakeTerm{answers: []string{changePhrase(c, sha)}}, "--proposal", prop)
	mustOK(f.t, out, err)
	return out
}

func (f *fx) parsedPolicy() *auth.Policy {
	f.t.Helper()
	p, err := auth.Parse([]byte(f.read(pathPolicy)))
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *fx) groupLine(name string) string {
	for _, ln := range strings.Split(f.read("/etc/group"), "\n") {
		if strings.HasPrefix(ln, name+":") {
			return ln
		}
	}
	return ""
}

func (f *fx) members(group string) []string {
	p := strings.Split(f.groupLine(group), ":")
	if len(p) < 4 || p[3] == "" {
		return nil
	}
	return strings.Split(p[3], ",")
}

// protectedSnapshot: credenciales, catálogo de cuentas y de conexiones (deben quedar intactos).
func (f *fx) protectedSnapshot() map[string]fileSnap {
	f.t.Helper()
	out := map[string]fileSnap{}
	s, err := treeSnapshot(f.p(credDir))
	if err != nil {
		f.t.Fatal(err)
	}
	for k, v := range s {
		out[credDir+"/"+k] = v
	}
	for _, p := range []string{pathAccounts, pathConns} {
		if f.has(p) {
			h, _ := sha256File(f.p(p))
			out[p] = fileSnap{Mode: f.mode(p), SHA256: h}
		}
	}
	return out
}

// directBase: instalación con cuenta Brevo, conexión PostgreSQL de QA con credencial de escritura, política v2 y el
// agente aislado ya con permisos de lectura (el estado del diagnóstico).
func directBase(t *testing.T) *fx {
	f := newFx(t, "")
	f.base()
	f.startHealth()
	f.setupConn("pg-dev", "--write-user", "rw_user")
	f.doChange("migrate-v2")
	f.doChange("grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "test,schemas,tables,columns,query")
	return f
}

func TestModoDirectoRegistroConcesionYRetiradaCompletos(t *testing.T) {
	f := directBase(t)
	prot := f.protectedSnapshot()
	pol0 := f.parsedPolicy()
	workerUID := uint32(0)
	for _, i := range pol0.Identities {
		if i.Name == "claude-worker" {
			workerUID = i.UID
		}
	}
	wheel0, docker0 := f.groupLine("wheel"), f.groupLine("docker")

	// --- registro: la frase sin «NO-ISOLATION» no basta ---
	prop, o, err := f.change("r.json", "register-direct", "--identity", "slim", "--uid", "1000", "--accept-no-isolation")
	mustOK(t, o, err)
	if !strings.Contains(o, "NO-ISOLATION") {
		t.Errorf("la propuesta no anuncia la frase con el riesgo:\n%s", o)
	}
	c, sha := changeSha(f, prop)
	before := f.state()
	tm := &fakeTerm{answers: []string{phraseOf(c, sha)}} // frase SIN el token de riesgo
	if _, err := f.applyChange(tm, "--proposal", prop); err == nil || !strings.Contains(err.Error(), "wrong confirmation") {
		t.Fatalf("la frase sin el riesgo aceptado debía cancelar: %v", err)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Fatalf("una cancelación cambió el estado: %v", d)
	}
	review := tm.log.String()
	for _, want := range []string{"direct mode", "wheel", "docker", "NOT a strong security boundary", "NONE"} {
		if !strings.Contains(strings.ToUpper(review), strings.ToUpper(want)) && !strings.Contains(review, want) {
			t.Errorf("la revisión no muestra %q:\n%s", want, review)
		}
	}
	out, err := f.applyChange(&fakeTerm{answers: []string{changePhrase(c, sha)}}, "--proposal", prop)
	mustOK(t, out, err)

	// CA-01: identidad registrada con su UID real, rol agente, SIN permisos
	pol := f.parsedPolicy()
	id, ok := pol.Identity(1000)
	if !ok || id.Name != "slim" || id.Role != auth.RoleAgent {
		t.Fatalf("identidad directa: %+v %v", id, ok)
	}
	if len(pol.AccountsFor(1000)) != 0 || len(pol.ConnectionsFor(1000)) != 0 {
		t.Fatal("el registro concedió permisos")
	}
	// acceso al socket: solo se AÑADE el grupo del agente; wheel/docker intactos; nunca el administrativo
	if !contains(f.members("secure-exec"), "slim") {
		t.Fatalf("slim sin acceso al socket: %s", f.groupLine("secure-exec"))
	}
	if contains(f.members("secure-exec-admin"), "slim") {
		t.Fatal("slim recibió el grupo administrativo")
	}
	if f.groupLine("wheel") != wheel0 || f.groupLine("docker") != docker0 {
		t.Fatal("se modificaron wheel o docker")
	}
	// registro directo 0600 con hash y fecha; auditoría
	if f.mode(pathDirectAgents) != 0600 {
		t.Errorf("modo del registro directo %o", f.mode(pathDirectAgents))
	}
	reg := f.read(pathDirectAgents)
	if !strings.Contains(reg, sha) || !strings.Contains(reg, `"registered_at": "2026-`) || !strings.Contains(reg, `"wheel"`) {
		t.Errorf("registro directo:\n%s", reg)
	}
	ls := f.auditLines()
	last := ls[len(ls)-1]
	if last["kind"] != kindRegisterDirect || last["outcome"] != "applied" || last["identity"] != "slim" {
		t.Errorf("auditoría: %v", last)
	}

	// --- permisos: lectura en la conexión y en la cuenta Brevo, uno a uno ---
	f.doDirect("grant", "--alias", "pg-dev", "--identity", "slim", "--ops", "test,schemas,tables,columns,query")
	f.doDirect("grant", "--alias", "tienda-a", "--identity", "slim", "--ops", "list,get")
	pol = f.parsedPolicy()
	for _, op := range []string{auth.OpDBTest, auth.OpDBSchemaList, auth.OpDBTableList, auth.OpDBColumnList, auth.OpPGQuery} {
		if !pol.AllowedConn(1000, "pg-dev", op) {
			t.Errorf("falta %s", op)
		}
	}
	if pol.AllowedConn(1000, "pg-dev", auth.OpPGChange) { // CA-06
		t.Error("se concedió pg.change.prepare sin pedirlo")
	}
	if !pol.Allowed(1000, "tienda-a", auth.OpList) || pol.Allowed(1000, "tienda-a", auth.OpCreate) || pol.Allowed(1000, "tienda-a", auth.OpApprove) {
		t.Error("permisos Brevo del agente directo incorrectos")
	}
	// CA-08: root sigue siendo el aprobador; CA-09: el agente aislado conserva lo suyo
	if r, ok := pol.Identity(0); !ok || r.Role != auth.RoleApprover || !pol.Allowed(0, "tienda-a", auth.OpApprove) {
		t.Error("root perdió el rol de aprobador")
	}
	if !pol.AllowedConn(workerUID, "pg-dev", auth.OpPGQuery) || !pol.Allowed(workerUID, "tienda-a", auth.OpCreate) {
		t.Error("el agente aislado perdió permisos")
	}
	if pol.AllowedConn(0, "pg-dev", auth.OpApprove) {
		t.Error("se concedió aprobación de conexión sin ninguna escritura concedida")
	}

	// CA-10: doctor avisa (no OK, no FAIL) del agente directo privilegiado y no presenta la aprobación como frontera
	dout, _ := f.ctl("doctor")
	if !strings.Contains(dout, "[WARN] D14 agent slim in DIRECT MODE with privileged groups") || !strings.Contains(dout, "NOT a strong security boundary") {
		t.Errorf("doctor no advierte del modo directo:\n%s", dout)
	}
	if strings.Contains(dout, "[FAIL] D14") || strings.Contains(dout, "[FAIL] D36") || strings.Contains(dout, "[OK  ] D14 agent slim") {
		t.Errorf("doctor clasifica mal al agente directo:\n%s", dout)
	}
	aout, err := f.ctl("agent-access", "status")
	mustOK(t, aout, err)
	if !strings.Contains(aout, "agent slim (uid 1000) [DIRECT MODE: no isolation]: HAS access") {
		t.Errorf("agent-access status:\n%s", aout)
	}

	// --- retirada: identidad, permisos y grupo del socket ---
	f.doDirect("revoke-direct", "--identity", "slim")
	pol = f.parsedPolicy()
	if _, ok := pol.Identity(1000); ok {
		t.Fatal("slim sigue en la política")
	}
	if strings.Contains(f.read(pathPolicy), `"slim"`) {
		t.Fatal("quedan permisos de slim")
	}
	if contains(f.members("secure-exec"), "slim") {
		t.Fatal("slim conserva el grupo del socket")
	}
	if f.groupLine("wheel") != wheel0 || f.groupLine("docker") != docker0 {
		t.Fatal("la retirada modificó wheel o docker")
	}
	if !pol.AllowedConn(workerUID, "pg-dev", auth.OpPGQuery) || !pol.Allowed(0, "tienda-a", auth.OpApprove) {
		t.Error("la retirada afectó al agente aislado o al aprobador")
	}
	if strings.Contains(f.read(pathDirectAgents), "slim") {
		t.Error("el registro directo conserva a slim")
	}
	// CA-07: credenciales, cuentas y conexiones intactas en todo el ciclo
	if d := diffState(prot, f.protectedSnapshot()); len(d) != 0 {
		t.Fatalf("se alteraron credenciales o catálogos: %v", d)
	}
	dout, _ = f.ctl("doctor")
	if strings.Contains(dout, "D14 agente slim") {
		t.Errorf("doctor sigue viendo al agente retirado:\n%s", dout)
	}
}

func TestModoDirectoRechazos(t *testing.T) {
	f := directBase(t)
	// propuesta sin aceptar el riesgo, sin uid o con nombre inválido: ni siquiera se escribe
	for _, args := range [][]string{
		{"register-direct", "--identity", "slim", "--uid", "1000"},
		{"register-direct", "--identity", "slim", "--accept-no-isolation"},
		{"register-direct", "--identity", "Slim;rm", "--uid", "1000", "--accept-no-isolation"},
		{"register-direct", "--identity", "slim", "--uid", "1000", "--accept-no-isolation", "--alias", "pg-dev"},
	} {
		if _, o, err := f.change("x.json", args...); err == nil {
			t.Errorf("%v debía rechazarse:\n%s", args, o)
		}
	}
	// el agente nunca recibe operations.approve; las operaciones no se cruzan entre conexiones y cuentas
	if _, _, err := f.change("x.json", "grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "approve"); err == nil {
		t.Error("approve debía rechazarse en la propuesta")
	}
	pol0 := f.read(pathPolicy)
	group0 := f.read("/etc/group")
	reject := func(want string, args ...string) {
		t.Helper()
		prop, o, err := f.change("x.json", args...)
		mustOK(t, o, err)
		c, sha := changeSha(f, prop)
		_, err = f.applyChange(&fakeTerm{answers: []string{changePhrase(c, sha)}}, "--proposal", prop)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: se esperaba «%s», se obtuvo %v", args, want, err)
		}
		if f.read(pathPolicy) != pol0 || f.read("/etc/group") != group0 || f.has(pathDirectAgents) {
			t.Fatalf("%v: un rechazo cambió el estado", args)
		}
		_ = os.Remove(prop)
	}
	reject("does not match", "register-direct", "--identity", "slim", "--uid", "1234", "--accept-no-isolation")
	reject("does not exist on the system", "register-direct", "--identity", "fantasma", "--uid", "1500", "--accept-no-isolation")
	reject("root cannot be an agent", "register-direct", "--identity", "root", "--uid", "0", "--accept-no-isolation")
	reject("not system accounts", "register-direct", "--identity", "brevo-svc", "--uid", "954", "--accept-no-isolation")
	w, _ := newEnvAt(f).user("claude-worker")
	reject("ISOLATED mode", "register-direct", "--identity", "claude-worker", "--uid", strconv.Itoa(w.UID), "--accept-no-isolation")
	reject("is not registered in direct mode", "revoke-direct", "--identity", "claude-worker")
	reject("does not apply to a Brevo account", "grant", "--alias", "tienda-a", "--identity", "claude-worker", "--ops", "query")
	reject("unknown operation", "grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "list")
	reject("is not an agent", "grant", "--alias", "tienda-a", "--identity", "root", "--ops", "list")

	// un usuario del grupo administrativo no puede ser agente
	f.addMember("secure-exec-admin", "slim")
	group0 = f.read("/etc/group")
	reject("administrative group", "register-direct", "--identity", "slim", "--uid", "1000", "--accept-no-isolation")
	f.delMember("secure-exec-admin", "slim")
	group0 = f.read("/etc/group")

	// registro duplicado
	f.doDirect("register-direct", "--identity", "slim", "--uid", "1000", "--accept-no-isolation")
	prop, o, err := f.change("dup.json", "register-direct", "--identity", "slim", "--uid", "1000", "--accept-no-isolation")
	mustOK(t, o, err)
	c, sha := changeSha(f, prop)
	if _, err := f.applyChange(&fakeTerm{answers: []string{changePhrase(c, sha)}}, "--proposal", prop); err == nil || !strings.Contains(err.Error(), "already contains") {
		t.Errorf("registro duplicado: %v", err)
	}
}

// Sin el registro directo, un agente privilegiado en la política sigue siendo FALLO: el modo aislado no se degrada.
func TestAgentePrivilegiadoSinRegistroDirectoSigueFallando(t *testing.T) {
	f := directBase(t)
	pol := f.read(pathPolicy)
	pol = strings.Replace(pol, `"identities": [`, `"identities": [{"name":"slim","uid":1000,"role":"agent"},`, 1) // edición manual (no soportada)
	f.write(pathPolicy, pol, 0600)
	dout, _ := f.ctl("doctor")
	if !strings.Contains(dout, "[FAIL] D14 agent slim without privileged groups") {
		t.Errorf("doctor debía FALLAR con un agente privilegiado no registrado:\n%s", dout)
	}
	// y un registro directo falso (uid ajeno) tampoco rebaja el fallo
	f.write(pathDirectAgents, `{"version":1,"agents":[{"identity":"slim","uid":4242,"registered_at":"x","proposal_sha256":"x","risk_acknowledged":true,"privileged_groups_at_registration":[]}]}`, 0600)
	dout, _ = f.ctl("doctor")
	if !strings.Contains(dout, "[FAIL] D14 agent slim without privileged groups") {
		t.Errorf("un registro con otro UID no debe rebajar el fallo:\n%s", dout)
	}
}

func TestModoDirectoFalloDeEscrituraRestaura(t *testing.T) {
	f := directBase(t)
	prop, _, err := f.change("r.json", "register-direct", "--identity", "slim", "--uid", "1000", "--accept-no-isolation")
	if err != nil {
		t.Fatal(err)
	}
	c, sha := changeSha(f, prop)
	before, group0 := f.state(), f.read("/etc/group")
	t.Setenv("SECEXCTL_TEST_FAIL", "after-config")
	out, err := f.applyChange(&fakeTerm{answers: []string{changePhrase(c, sha)}}, "--proposal", prop)
	os.Unsetenv("SECEXCTL_TEST_FAIL")
	if err == nil {
		t.Fatalf("debía fallar\n%s", out)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("estado no restaurado: %v", d)
	}
	if f.read("/etc/group") != group0 || f.called("usermod -aG secure-exec slim") != 0 {
		t.Error("se tocaron grupos pese al fallo")
	}
	if got := outcomes(f.auditLines()); !strings.HasSuffix(got, "started,failed") {
		t.Errorf("auditoría %s", got)
	}
}

func TestModoDirectoNoSeRetiraConOperacionesVivas(t *testing.T) {
	f := directBase(t)
	f.doDirect("register-direct", "--identity", "slim", "--uid", "1000", "--accept-no-isolation")
	rec := `{"id":"0123456789abcdef0123456789abcdef","state":"pending","requester":{"name":"slim","uid":1000,"pid":1},"expires_at":"2099-01-01T00:00:00Z"}`
	f.write(stateDir+"/operations-db/0123456789abcdef0123456789abcdef.dbop.json", rec, 0600)
	prop, _, err := f.change("v.json", "revoke-direct", "--identity", "slim")
	if err != nil {
		t.Fatal(err)
	}
	c, sha := changeSha(f, prop)
	if _, err := f.applyChange(&fakeTerm{answers: []string{changePhrase(c, sha)}}, "--proposal", prop); err == nil || !strings.Contains(err.Error(), "has live operations") {
		t.Fatalf("debía impedirse: %v", err)
	}
	if _, ok := f.parsedPolicy().Identity(1000); !ok {
		t.Fatal("se retiró pese al bloqueo")
	}
	// expirada: ya no bloquea
	f.write(stateDir+"/operations-db/0123456789abcdef0123456789abcdef.dbop.json", strings.Replace(rec, "2099", "2001", 1), 0600)
	f.doDirect("revoke-direct", "--identity", "slim")
}

// Las propuestas anteriores (sin los campos nuevos) siguen siendo canónicas y válidas.
func TestPropuestasPreviasSiguenSiendoValidas(t *testing.T) {
	c := &changeProposal{SchemaVersion: proposalSchema, Kind: kindGrants, Alias: "pg-dev", Identity: "claude-worker", Grant: []string{"query"}}
	b, _, err := encodeChange(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "uid") || strings.Contains(string(b), "accept_no_isolation") {
		t.Fatalf("los campos nuevos aparecen en propuestas que no los usan: %s", b)
	}
	if _, _, err := parseChange(b); err != nil {
		t.Fatal(err)
	}
	u := uint32(1000)
	bad := &changeProposal{SchemaVersion: proposalSchema, Kind: kindGrants, Alias: "pg-dev", Identity: "claude-worker", Grant: []string{"query"}, UID: &u}
	if _, _, err := encodeChange(bad); err == nil {
		t.Error("uid fuera de register-direct debía rechazarse")
	}
}
