package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// RC2: el rollback hacia v0.1 (sin autenticación) no puede reabrir la escritura directa al agente.

// migrado devuelve un sistema v0.1 ya actualizado a v0.2 y la instantánea de v0.1.
func migrado(t *testing.T) (*fx, map[string]fileSnap) {
	t.Helper()
	f := newFx(t, "")
	f.v01()
	v01 := f.state()
	mustOK(t, "", func() error { _, e := f.ctl("upgrade", "--src", f.src); return e }())
	if !f.groupHas("claude-worker", "secure-exec") {
		t.Fatal("el upgrade añade al agente al grupo del socket")
	}
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	return f, v01
}

func (f *fx) logLines(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(f.p("/var/backups/secure-executor/rollback.log"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func (f *fx) gidSocket() int {
	e := newEnv(os.Stdout)
	e.Root = f.root
	g, _ := gidOf(e, "secure-exec")
	return g
}

func TestRollbackNormalHaciaV02NoRevocaNada(t *testing.T) {
	f, _ := migrado(t)
	mustOK(t, "", func() error {
		_, e := f.ctl("account", "add", "--alias", "tienda-a", "--key-file", f.key("a"))
		return e
	}())
	out, err := f.ctl("rollback") // el último respaldo es de v0.2 (account-add): destino NO legacy
	mustOK(t, out, err)
	if !f.groupHas("claude-worker", "secure-exec") || f.called("gpasswd") != 0 {
		t.Fatal("un rollback hacia v0.2 no debe revocar el acceso del agente")
	}
	if l := f.logLines(t); len(l) == 0 || !strings.Contains(l[len(l)-1], `"target_legacy":false`) || !strings.Contains(l[len(l)-1], `"outcome":"ok"`) {
		t.Fatalf("registro: %v", l)
	}
}

func TestRollbackAV01ExigeAutorizarLaRevocacion(t *testing.T) {
	f, _ := migrado(t)
	antes := f.state()
	out, err := f.ctl("rollback")
	if err == nil || !strings.Contains(out, "--revoke-agents") || !strings.Contains(out, "BLOCKED") {
		t.Fatalf("sin autorización debe negarse: %v\n%s", err, out)
	}
	if d := diffState(antes, f.state()); len(d) != 0 || !f.groupHas("claude-worker", "secure-exec") || f.called("gpasswd") != 0 {
		t.Fatalf("no debe cambiar nada: %v", d)
	}
	l := f.logLines(t)
	if len(l) != 1 || !strings.Contains(l[0], `"target_legacy":true`) || !strings.Contains(l[0], `"outcome":"error"`) {
		t.Fatalf("el intento queda registrado: %v", l)
	}
}

func TestRollbackAV01RevocaVerificaYRestaura(t *testing.T) {
	f, v01 := migrado(t)
	out, err := f.ctl("rollback", "--revoke-agents")
	mustOK(t, out, err)
	if d := diffState(v01, f.state()); len(d) != 0 {
		t.Fatalf("v0.1 restaurado exactamente: %v", d)
	}
	if f.groupHas("claude-worker", "secure-exec") || !f.active {
		t.Fatal("el agente sin acceso y v0.1 activo")
	}
	// orden: la revocación ocurre ANTES de reiniciar v0.1
	iRev, iRestart := -1, -1
	for i, c := range f.calls {
		if strings.HasPrefix(c, "gpasswd -d claude-worker secure-exec") && iRev < 0 {
			iRev = i
		}
		if c == "systemctl restart secure-executor.service" && iRestart < 0 {
			iRestart = i
		}
	}
	if iRev < 0 || iRestart < 0 || iRev > iRestart {
		t.Fatalf("revocar → verificar → recién entonces restaurar/arrancar: %v", f.calls)
	}
	// ausencia de acceso del agente al v0.1 restaurado: por las tres vías
	st, _ := f.ctl("agent-access", "status")
	if !strings.Contains(st, "NO access") || !strings.Contains(st, "processes with effective access: 0") {
		t.Fatalf("%s", st)
	}
	// registro sin credenciales
	b, _ := os.ReadFile(f.p("/var/backups/secure-executor/rollback.log"))
	if fi, _ := os.Stat(f.p("/var/backups/secure-executor/rollback.log")); fi.Mode().Perm() != 0600 {
		t.Errorf("rollback.log modo %o", fi.Mode().Perm())
	}
	for _, bad := range []string{"xkeysib", "FAKE", "password"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("el registro contiene %q", bad)
		}
	}
	if !strings.Contains(string(b), `"revoked":["claude-worker"]`) || !strings.Contains(string(b), `"outcome":"ok"`) {
		t.Fatalf("%s", b)
	}
	// volver a v0.2 devuelve al agente al grupo
	mustOK(t, "", func() error { _, e := f.ctl("upgrade", "--src", f.src); return e }())
	if !f.groupHas("claude-worker", "secure-exec") {
		t.Fatal("el nuevo upgrade debe devolver al agente al grupo del socket")
	}
}

func TestRollbackConAgenteActivoSeNiegaSinCambiarNada(t *testing.T) {
	f, _ := migrado(t)
	f.addProc(4242, "claude", 1001, f.gidSocket(), 1001)
	antes := f.state()
	out, err := f.ctl("rollback", "--revoke-agents")
	if err == nil || !strings.Contains(out, "pid 4242") || !strings.Contains(out, "BLOCKED") {
		t.Fatalf("%v\n%s", err, out)
	}
	if d := diffState(antes, f.state()); len(d) != 0 || !f.groupHas("claude-worker", "secure-exec") || f.called("gpasswd") != 0 || f.called("systemctl restart") != 0 {
		t.Fatalf("con un agente activo no se revoca ni se restaura nada: %v %v", d, f.calls)
	}
	// un proceso del agente SIN el grupo del socket (p. ej. un «systemd --user» iniciado tras revocar)
	// no tiene acceso al socket de v0.1: no bloquea
	f.delProc(4242)
	f.addProc(4243, "systemd", 1001, 1001)
	if out, err = f.ctl("agent-access", "status"); err != nil || !strings.Contains(out, "processes with effective access: 0") {
		t.Fatalf("%v\n%s", err, out)
	}
	f.delProc(4243)
	out, err = f.ctl("rollback", "--revoke-agents")
	mustOK(t, out, err)
}

func TestRollbackDetectaAccesoHeredadoPorGrupoSuplementarioDeProceso(t *testing.T) {
	f, _ := migrado(t)
	gid := f.gidSocket()
	// un proceso del AGENTE que tiene el grupo del socket solo como grupo suplementario heredado
	// (su primario es otro y /etc/group ya no lo lista): las credenciales efectivas mandan
	f.delMember("secure-exec", "claude-worker")
	f.addProc(5000, "bash", 1001, 1001, 20, gid)
	out, err := f.ctl("rollback", "--revoke-agents")
	if err == nil || !strings.Contains(out, "pid 5000") || !strings.Contains(out, "effective credentials") {
		t.Fatalf("%v\n%s", err, out)
	}
	f.delProc(5000)
	// los demás usuarios con acceso (operador, servicio, usuarios que ya usaban v0.1) NO son agentes:
	// con v0.1 recuperan el acceso que tenían antes de migrar
	f.addProc(5001, "sh", 0, gid)
	f.addProc(5002, "secure-executor", 954, gid)
	f.addProc(5003, "bash", 1500, 1500, gid)
	if out, err = f.ctl("rollback", "--revoke-agents"); err != nil {
		t.Fatalf("no son agentes: %v\n%s", err, out)
	}
}

func TestRollbackConAgenteQueYaNoEstaEnElArchivoPeroSigueConElGrupoEnVivo(t *testing.T) {
	f, _ := migrado(t)
	f.delMember("secure-exec", "claude-worker") // alguien lo quitó del archivo, pero su proceso conserva el grupo
	f.addProc(777, "claude", 1001, 1001, f.gidSocket())
	out, err := f.ctl("rollback", "--revoke-agents")
	if err == nil || !strings.Contains(out, "pid 777") {
		t.Fatalf("las credenciales efectivas mandan sobre /etc/group: %v\n%s", err, out)
	}
}

func TestRollbackRevocacionFallidaNoRestauraNada(t *testing.T) {
	cases := map[string]func(f *fx){
		"gpasswd falla": func(f *fx) { f.gpasswdFail = true },
		"NSS lo mantiene en el grupo": func(f *fx) {
			f.nssExtra = map[string][]int{"claude-worker": {f.gidSocket()}}
			f.delMember("secure-exec", "claude-worker")
		},
		"el grupo es su grupo primario": func(f *fx) {
			f.write("/etc/passwd", regexp.MustCompile(`(claude-worker:x:1001:)\d+`).ReplaceAllString(f.read("/etc/passwd"), "${1}953"), 0644)
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f, _ := migrado(t)
			mut(f)
			antes := f.state()
			out, err := f.ctl("rollback", "--revoke-agents")
			if err == nil {
				t.Fatalf("debía fallar:\n%s", out)
			}
			if d := diffState(antes, f.state()); len(d) != 0 || f.called("systemctl restart") != 0 {
				t.Fatalf("no se restaura nada ante una revocación fallida: %v", d)
			}
			if l := f.logLines(t); len(l) == 0 || !strings.Contains(l[len(l)-1], `"outcome":"error"`) {
				t.Fatalf("queda registrado: %v", l)
			}
			if !f.active {
				t.Error("v0.2 sigue activo")
			}
		})
	}
}

func TestRollbackProcesoResidualAparecidoDuranteLaRevocacionRevierte(t *testing.T) {
	f, _ := migrado(t)
	f.onGpasswd = func() { f.addProc(9001, "claude", 1001, 1001, f.gidSocket()) } // un proceso aparece mientras se revoca
	antes := f.state()
	out, err := f.ctl("rollback", "--revoke-agents")
	if err == nil || !strings.Contains(out, "could not be verified") {
		t.Fatalf("%v\n%s", err, out)
	}
	if d := diffState(antes, f.state()); len(d) != 0 || f.called("systemctl restart") != 0 {
		t.Fatalf("%v", d)
	}
	if !f.groupHas("claude-worker", "secure-exec") {
		t.Fatal("al abortar, v0.2 sigue intacto y el acceso revocado se devuelve")
	}
}

func TestRollbackNoRecuperableSiHayOperacionesEnVuelo(t *testing.T) {
	ahora := newFx(t, "").clock // el reloj del almacén es el de las pruebas
	bloquean := map[string]func(f *fx){
		"pendiente vigente":           func(f *fx) { f.addOp("a"+strings.Repeat("0", 31), "pending", ahora.Add(10*time.Minute), false) },
		"escritura en curso":          func(f *fx) { f.addOp("b"+strings.Repeat("0", 31), "executing", ahora.Add(-time.Hour), false) },
		"indeterminada sin conciliar": func(f *fx) { f.addOp("c"+strings.Repeat("0", 31), "indeterminate", ahora.Add(-time.Hour), false) },
		"registro ilegible": func(f *fx) {
			f.write("/var/lib/secure-executor/operations/d"+strings.Repeat("0", 31)+".json", "{no es json", 0600)
		},
	}
	for name, mut := range bloquean {
		t.Run("bloquea/"+name, func(t *testing.T) {
			f, _ := migrado(t)
			mut(f)
			antes := f.state()
			out, err := f.ctl("rollback", "--revoke-agents")
			if err == nil || !strings.Contains(out, "cannot be recovered safely") {
				t.Fatalf("%v\n%s", err, out)
			}
			if d := diffState(antes, f.state()); len(d) != 0 || f.called("gpasswd") != 0 || !f.groupHas("claude-worker", "secure-exec") {
				t.Fatalf("no se revoca ni se restaura nada: %v", d)
			}
		})
	}
	t.Run("no bloquean (recuperables)", func(t *testing.T) {
		f, _ := migrado(t)
		f.addOp("e"+strings.Repeat("0", 31), "pending", ahora.Add(-time.Hour), false) // vencida
		f.addOp("f"+strings.Repeat("0", 31), "executed", ahora.Add(-time.Hour), false)
		f.addOp("1"+strings.Repeat("0", 31), "indeterminate", ahora.Add(-time.Hour), true) // conciliada
		f.addOp("2"+strings.Repeat("0", 31), "rejected", ahora.Add(time.Hour), false)
		out, err := f.ctl("rollback", "--revoke-agents")
		mustOK(t, out, err)
		// el estado de operaciones NO se toca: permanece en disco
		if !f.has("/var/lib/secure-executor/operations/e" + strings.Repeat("0", 31) + ".json") {
			t.Fatal("el rollback no borra el estado")
		}
	})
	t.Run("hacia v0.2 no bloquean", func(t *testing.T) {
		f, _ := migrado(t)
		mustOK(t, "", func() error {
			_, e := f.ctl("account", "add", "--alias", "tienda-a", "--key-file", f.key("a"))
			return e
		}())
		f.addOp("a"+strings.Repeat("0", 31), "pending", ahora.Add(10*time.Minute), false)
		out, err := f.ctl("rollback")
		mustOK(t, out, err)
	})
}

func TestRollbackInterrumpidoSeRecuperaYNuncaDejaV01ConAgente(t *testing.T) {
	for _, fp := range []string{"rb-after-revoke", "rb-after-restore", "rb-health"} {
		t.Run(fp, func(t *testing.T) {
			f, _ := migrado(t)
			estadoV02 := f.state()
			out, err := f.ctlFail(fp, "rollback", "--revoke-agents")
			if err == nil {
				t.Fatalf("debía fallar en %s:\n%s", fp, out)
			}
			// v0.2 vuelve a estar en pie y el acceso revocado se devuelve (v0.1 nunca llegó a servir)
			if d := diffState(estadoV02, f.state()); len(d) != 0 {
				t.Fatalf("estado de v0.2 restaurado: %v\n%s", d, out)
			}
			if !f.groupHas("claude-worker", "secure-exec") || !f.active {
				t.Fatalf("v0.2 activo con el agente de nuevo con acceso (v0.1 no estuvo activo): activo=%v\n%s", f.active, out)
			}
			if l := f.logLines(t); len(l) == 0 || !strings.Contains(l[len(l)-1], `"outcome":"error"`) {
				t.Fatalf("%v", l)
			}
			// recuperación después del fallo: el mismo comando ahora termina
			out, err = f.ctl("rollback", "--revoke-agents")
			mustOK(t, out, err)
			if f.groupHas("claude-worker", "secure-exec") {
				t.Fatal("tras el rollback completo el agente no tiene acceso")
			}
		})
	}
}

func TestRollbackPorCaidaDelProcesoSeReejecutaDeFormaIdempotente(t *testing.T) {
	// simula un corte (sin manejadores): revocado y a medio restaurar; v0.1 aún NO arrancó
	f, v01 := migrado(t)
	f.delMember("secure-exec", "claude-worker") // la revocación llegó a hacerse
	f.write("/usr/local/bin/.secure-exec.secexctl-tmp", "parcial", 0600)
	out, err := f.ctl("rollback", "--revoke-agents")
	mustOK(t, out, err)
	if d := diffState(v01, f.state()); len(d) != 0 {
		t.Fatalf("%v", d)
	}
	if !f.active {
		t.Fatal("activo")
	}
}

func TestUpgradeFallidoRevocaAlAgenteAntesDeReiniciarV01(t *testing.T) {
	f := newFx(t, "")
	f.v01()
	out, err := f.ctlFail("after-unit", "upgrade", "--src", f.src)
	if err == nil || !strings.Contains(out, "the previous state was restored") {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.groupHas("claude-worker", "secure-exec") || !f.active {
		t.Fatalf("la restauración automática de v0.1 no puede dejar al agente creado con acceso al socket")
	}
	iRev, iRestart := -1, -1
	for i, c := range f.calls {
		if strings.HasPrefix(c, "gpasswd -d claude-worker secure-exec") {
			iRev = i
		}
		if c == "systemctl restart secure-executor.service" {
			iRestart = i
		}
	}
	if iRev < 0 || iRestart < 0 || iRev > iRestart {
		t.Fatalf("revocar antes de reiniciar v0.1: %v", f.calls)
	}
}

func TestUpgradeFallidoNoIniciaV01SiNoPuedeAsegurarLaRevocacion(t *testing.T) {
	f := newFx(t, "")
	f.v01()
	f.gpasswdFail = true
	f.active = true
	out, err := f.ctlFail("after-unit", "upgrade", "--src", f.src)
	if err == nil || !strings.Contains(out, "v0.1 service was NOT started") {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.active {
		t.Fatal("v0.1 no debe quedar activo con el agente con acceso")
	}
	if !f.has("/usr/local/libexec/secure-executor") {
		t.Fatal("los archivos sí se restauran")
	}
}

func TestAgentAccessRevocarYConcederManual(t *testing.T) {
	f, _ := migrado(t)
	f.addProc(31, "claude", 1001, 1001, f.gidSocket())
	if out, err := f.ctl("agent-access", "revoke"); err == nil || !strings.Contains(out, "end them before revoking") {
		t.Fatalf("con procesos vivos no revoca: %v\n%s", err, out)
	}
	f.delProc(31)
	out, err := f.ctl("agent-access", "revoke")
	mustOK(t, out, err)
	if f.groupHas("claude-worker", "secure-exec") {
		t.Fatal("revocado")
	}
	out, err = f.ctl("agent-access", "grant")
	mustOK(t, out, err)
	if !f.groupHas("claude-worker", "secure-exec") {
		t.Fatal("concedido")
	}
}

func TestRollbackEnSimulacroNoCambiaNada(t *testing.T) {
	f, _ := migrado(t)
	antes := f.state()
	out, err := f.ctl("--dry-run", "rollback", "--revoke-agents")
	mustOK(t, out, err)
	if d := diffState(antes, f.state()); len(d) != 0 || !f.groupHas("claude-worker", "secure-exec") {
		t.Fatalf("%v", d)
	}
	if !strings.Contains(out, "DRY: gpasswd -d claude-worker secure-exec") {
		t.Fatalf("el simulacro muestra lo que revocaría:\n%s", out)
	}
	if len(f.logLines(t)) != 0 {
		t.Fatal("un simulacro no escribe registros")
	}
}

// ---------- aprobador humano (slim) y comprobaciones nuevas del doctor ----------

func TestAprobadorHumanoRecibeAccesoAlCanalAdministrativo(t *testing.T) {
	f := newFx(t, "")
	mustOK(t, "", func() error { _, e := f.ctl("install", "--src", f.src); return e }())
	out, err := f.ctl("account", "add", "--alias", "tienda-a", "--key-file", f.key("a"), "--approver", "slim", "--apply")
	mustOK(t, out, err)
	if !f.groupHas("slim", "secure-exec-admin") {
		t.Fatal("el aprobador humano debe poder atravesar el directorio administrativo")
	}
	if !strings.Contains(f.read("/etc/secure-executor/policy.json"), `"slim"`) {
		t.Fatal("slim en la política como aprobador")
	}
	// el agente nunca se añade al grupo administrativo; y el doctor lo vigila
	if f.groupHas("claude-worker", "secure-exec-admin") {
		t.Fatal("el agente no pertenece al grupo administrativo")
	}
	doc, _ := f.ctl("doctor")
	if strings.Contains(doc, "[FAIL") || !strings.Contains(doc, "D32") {
		t.Fatalf("%s", doc)
	}
	if !strings.Contains(doc, "[WARN] D33") { // slim ∈ wheel/docker en el fixture
		t.Fatalf("aviso por grupos privilegiados del aprobador:\n%s", doc)
	}
	// si se le quita el grupo, el doctor lo detecta
	f.delMember("secure-exec-admin", "slim")
	if doc, _ = f.ctl("doctor"); !strings.Contains(doc, "[FAIL] D32") {
		t.Fatalf("%s", doc)
	}
}

func TestWorkerCheckDetectaCredencialesHeredadasYHomeCompartido(t *testing.T) {
	f := newFx(t, "")
	mustOK(t, "", func() error { _, e := f.ctl("install", "--src", f.src); return e }())
	home := f.p("/home/claude-worker")
	_ = os.MkdirAll(filepath.Join(home, "projects"), 0750)
	_ = os.Chmod(home, 0700)
	out, err := f.ctl("worker", "check")
	if err != nil || strings.Contains(out, "[FAIL") {
		t.Fatalf("base limpia: %v\n%s", err, out)
	}
	casos := map[string]struct {
		mut func()
		id  string
	}{
		"credenciales SSH heredadas": {func() { _ = os.MkdirAll(filepath.Join(home, ".ssh"), 0700) }, "W08"},
		"credenciales AWS":           {func() { _ = os.MkdirAll(filepath.Join(home, ".aws"), 0700) }, "W08"},
		"token de GitHub":            {func() { _ = os.MkdirAll(filepath.Join(home, ".config/gh"), 0700) }, "W08"},
		"home legible por otros":     {func() { _ = os.Chmod(home, 0755) }, "W06"},
		"enlace al home de slim":     {func() { _ = os.Symlink("/home/operator/.claude", filepath.Join(home, "slim-claude")) }, "W10"},
		"directorio escribible por todos": {func() {
			_ = os.MkdirAll(filepath.Join(home, "publico"), 0777)
			_ = os.Chmod(filepath.Join(home, "publico"), 0777)
		}, "W10"},
		"slim en el grupo del worker": {func() { f.addMember("claude-worker", "slim") }, "W07"},
		"worker en wheel":             {func() { f.addMember("wheel", "claude-worker") }, "W03"},
		"credenciales de Claude abiertas": {func() {
			_ = os.MkdirAll(filepath.Join(home, ".claude"), 0700)
			_ = os.WriteFile(filepath.Join(home, ".claude/.credentials.json"), []byte("{}"), 0644)
		}, "W09"},
	}
	for n, c := range casos {
		t.Run(n, func(t *testing.T) {
			f2 := newFx(t, "")
			mustOK(t, "", func() error { _, e := f2.ctl("install", "--src", f2.src); return e }())
			h := f2.p("/home/claude-worker")
			_ = os.MkdirAll(filepath.Join(h, "projects"), 0750)
			_ = os.Chmod(h, 0700)
			home = h
			f = f2
			c.mut()
			out, _ := f2.ctl("worker", "check")
			if !strings.Contains(out, "[FAIL] "+c.id) {
				t.Fatalf("esperaba FAIL %s:\n%s", c.id, out)
			}
		})
	}
}

func TestSimulacroDeUpgradeMuestraLosCambiosDeGruposDelAprobador(t *testing.T) {
	f := newFx(t, "")
	f.v01()
	out, err := f.ctl("--dry-run", "upgrade", "--src", f.src, "--approver", "slim")
	mustOK(t, out, err)
	if !strings.Contains(out, "DRY: usermod -aG secure-exec-admin slim") {
		t.Fatalf("el simulacro debe mostrar que slim recibiría el grupo administrativo:\n%s", out)
	}
	if f.groupHas("slim", "secure-exec-admin") {
		t.Fatal("un simulacro no cambia grupos")
	}
}
