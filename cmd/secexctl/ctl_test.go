package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func mustOK(t *testing.T, out string, err error) string {
	t.Helper()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return out
}

func TestPlataformas(t *testing.T) {
	casos := []struct {
		osrel string
		ok    bool
	}{
		{"ID=manjaro\nID_LIKE=arch\n", true},
		{"ID=arch\n", true},
		{"ID=ubuntu\nVERSION_ID=\"24.04\"\n", true},
		{"ID=ubuntu\nVERSION_ID=\"22.04\"\n", false},
		{"ID=debian\nVERSION_ID=\"12\"\n", false},
		{"ID=fedora\n", false},
	}
	for _, c := range casos {
		f := newFx(t, c.osrel)
		out, err := f.ctl("platform")
		mustOK(t, out, err)
		if strings.Contains(out, "supported: true") != c.ok {
			t.Errorf("%q: %s", c.osrel, out)
		}
		out, err = f.ctl("install", "--src", f.src)
		if c.ok && err != nil || !c.ok && (err == nil || !strings.Contains(out, "unsupported platform")) {
			t.Errorf("install en %q: %v\n%s", c.osrel, err, out)
		}
		if !c.ok && f.has("/usr/local/libexec/secure-executor") {
			t.Errorf("no debía instalar nada en %q", c.osrel)
		}
		if !c.ok { // bajo responsabilidad del operador
			if _, err = f.ctl("--allow-unsupported-platform", "install", "--src", f.src); err != nil {
				t.Errorf("--allow-unsupported-platform: %v", err)
			}
		}
	}
}

func TestBinarioDeOtraArquitecturaSeRechaza(t *testing.T) {
	f := newFx(t, "")
	other := uint16(0xb7)
	if hostMachine() == 0xb7 {
		other = 0x3e
	}
	f.writeBytes(filepath.Join(f.src, "secure-exec"), elfBytes(other), 0755)
	out, err := f.ctl("install", "--src", f.src)
	if err == nil || !strings.Contains(out, "architecture") || f.has("/usr/local/bin/secure-exec") {
		t.Fatalf("%v\n%s", err, out)
	}
	f.writeBytes(filepath.Join(f.src, "secure-exec"), []byte("no soy un ELF"), 0755)
	if out, err = f.ctl("install", "--src", f.src); err == nil || !strings.Contains(out, "ELF") {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.called("groupadd") != 0 {
		t.Fatal("el preflight falla antes de crear identidades")
	}
}

func TestInstalacionNuevaSinCuentasQuedaInactiva(t *testing.T) {
	f := newFx(t, "")
	out, err := f.ctl("install", "--src", f.src)
	mustOK(t, out, err)
	if !strings.Contains(out, "INACTIVE") || f.called("systemctl start") != 0 || f.called("systemctl restart") != 0 {
		t.Fatalf("sin cuentas no se activa:\n%s", out)
	}
	for _, p := range []string{"/usr/local/bin/secure-exec", "/usr/local/bin/secure-exec-admin", "/usr/local/libexec/secure-executor"} {
		if f.mode(p) != 0755 {
			t.Errorf("%s modo %o", p, f.mode(p))
		}
	}
	if f.read("/etc/systemd/system/secure-executor.service") != unitText(defaultNames()) {
		t.Error("la unidad instalada no es la generada")
	}
	if f.mode("/etc/secure-executor") != 0700 || f.mode("/etc/secure-executor/credentials") != 0700 {
		t.Error("directorios de configuración 0700")
	}
	// identidades: grupos, servicio y agente dedicado, sin privilegios
	e := newEnv(os.Stdout)
	e.Root = f.root
	if !e.groupExists("secure-exec") || !e.groupExists("secure-exec-admin") {
		t.Fatal("grupos")
	}
	if bad := e.privilegedMembership("claude-worker"); len(bad) > 0 {
		t.Fatalf("claude-worker con privilegios: %v", bad)
	}
	gs := e.groupsOf("claude-worker")
	if !contains(gs, "secure-exec") || contains(gs, "secure-exec-admin") || contains(gs, "wheel") {
		t.Fatalf("grupos de claude-worker: %v", gs)
	}
	if !contains(e.groupsOf("brevo-svc"), "secure-exec-admin") {
		t.Fatalf("el servicio debe pertenecer al grupo administrativo: %v", e.groupsOf("brevo-svc"))
	}
	// segunda instalación: no sobrescribe
	if out, err = f.ctl("install", "--src", f.src); err == nil || !strings.Contains(out, "upgrade") {
		t.Fatalf("install sobre lo instalado: %v\n%s", err, out)
	}
}

func TestCuentaNuevaFlujoCompletoYDoctorLimpio(t *testing.T) {
	f := newFx(t, "")
	mustOK(t, "", func() error { _, e := f.ctl("install", "--src", f.src); return e }())
	out, err := f.ctl("account", "add", "--alias", "tienda-a", "--key-file", f.key("a"), "--apply")
	mustOK(t, out, err)
	if f.called("systemctl restart") != 1 || !f.active {
		t.Fatalf("--apply reinicia y comprueba:\n%s", out)
	}
	if f.mode("/etc/secure-executor/credentials/brevo_tienda_a") != 0600 {
		t.Error("credencial 0600")
	}
	if !strings.Contains(f.read("/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf"), "LoadCredential=brevo_tienda_a:/etc/secure-executor/credentials/brevo_tienda_a") {
		t.Error("LoadCredential de la cuenta")
	}
	pol := f.read("/etc/secure-executor/policy.json")
	for _, w := range []string{`"claude-worker"`, `"approver"`, `"operations.approve"`, `"templates.create"`, `"tienda-a"`} {
		if !strings.Contains(pol, w) {
			t.Errorf("política sin %s:\n%s", w, pol)
		}
	}
	// una segunda cuenta solo para lectura, sin recompilar nada
	mustOK(t, "", func() error {
		_, e := f.ctl("account", "add", "--alias", "tienda-b", "--key-file", f.key("b"), "--agent-ops", "list,get", "--apply")
		return e
	}())
	pol = f.read("/etc/secure-executor/policy.json")
	if strings.Count(pol, "templates.create") != 1 {
		t.Errorf("tienda-b solo lectura:\n%s", pol)
	}
	out, err = f.ctl("doctor")
	if err != nil || strings.Contains(out, "[FAIL]") {
		t.Fatalf("doctor:\n%s", out)
	}
	out, _ = f.ctl("account", "list")
	if !strings.Contains(out, "tienda-a") || !strings.Contains(out, "tienda-b") || strings.Contains(out, "PROBLEMA") {
		t.Fatalf("%s", out)
	}
}

func TestCuentasValidacionesYProteccionDeCredenciales(t *testing.T) {
	f := newFx(t, "")
	mustOK(t, "", func() error { _, e := f.ctl("install", "--src", f.src); return e }())
	mustOK(t, "", func() error {
		_, e := f.ctl("account", "add", "--alias", "tienda-a", "--key-file", f.key("a"))
		return e
	}())
	antes := f.state()
	casos := map[string][]string{
		"alias duplicado":    {"account", "add", "--alias", "tienda-a", "--key-file", f.key("a2")},
		"alias inválido":     {"account", "add", "--alias", "Tienda_A!", "--key-file", f.key("x")},
		"operación inválida": {"account", "add", "--alias", "tienda-c", "--key-file", f.key("c"), "--agent-ops", "borrar"},
		"sin clave":          {"account", "add", "--alias", "tienda-c"},
		"clave y stdin":      {"account", "add", "--alias", "tienda-c", "--key-file", f.key("c"), "--key-stdin"},
		"cuenta inexistente": {"account", "disable", "--alias", "nope"},
	}
	for n, a := range casos {
		if _, err := f.ctl(a...); err == nil {
			t.Errorf("%s: debía fallar", n)
		}
	}
	bad := filepath.Join(f.root, "keys", "mala")
	f.writeBytes(bad, []byte("no-es-una-clave"), 0600)
	if out, err := f.ctl("account", "add", "--alias", "tienda-c", "--key-file", bad); err == nil || !strings.Contains(out, "expected format") {
		t.Errorf("clave con formato inválido: %v %s", err, out)
	}
	if d := diffState(antes, f.state()); len(d) != 0 {
		t.Fatalf("los intentos fallidos no cambian nada: %v", d)
	}
	// credencial existente: no se sobrescribe; con --replace-key queda copia
	f.writeBytes(f.p("/etc/secure-executor/credentials/brevo_tienda_d"), []byte("xkeysib-OLD-0000000000000000000\n"), 0600)
	if out, err := f.ctl("account", "add", "--alias", "tienda-d", "--key-file", f.key("d")); err == nil || !strings.Contains(out, "replace-key") {
		t.Fatalf("no sobrescribe: %v\n%s", err, out)
	}
	if f.read("/etc/secure-executor/credentials/brevo_tienda_d") != "xkeysib-OLD-0000000000000000000\n" {
		t.Fatal("la credencial existente cambió")
	}
	mustOK(t, "", func() error {
		_, e := f.ctl("account", "add", "--alias", "tienda-d", "--key-file", f.key("d"), "--replace-key")
		return e
	}())
	m, _ := filepath.Glob(f.p("/etc/secure-executor/credentials/brevo_tienda_d.prev-*"))
	if len(m) != 1 {
		t.Fatalf("copia previa: %v", m)
	}
	if b, _ := os.ReadFile(m[0]); string(b) != "xkeysib-OLD-0000000000000000000\n" {
		t.Fatal("la copia no contiene la clave anterior")
	}
	// deshabilitar no borra la credencial
	mustOK(t, "", func() error { _, e := f.ctl("account", "disable", "--alias", "tienda-a"); return e }())
	if !f.has("/etc/secure-executor/credentials/brevo_tienda_a") || !strings.Contains(f.read("/etc/secure-executor/accounts.json"), `"enabled": false`) {
		t.Fatal("disable conserva la credencial")
	}
	// ninguna salida contiene claves
	out, _ := f.ctl("account", "list")
	if strings.Contains(out, "xkeysib") {
		t.Fatal("la salida no debe mostrar claves")
	}
}

func TestActualizacionDesdeV01(t *testing.T) {
	f := newFx(t, "")
	f.v01()
	keyBefore := f.read("/etc/secure-executor/brevo-api-key")
	antes := f.state()
	out, err := f.ctl("upgrade", "--src", f.src)
	mustOK(t, out, err)
	// respaldo con todo lo anterior
	ids, _ := filepath.Glob(f.p("/var/backups/secure-executor/*-upgrade"))
	if len(ids) != 1 {
		t.Fatalf("respaldo: %v", ids)
	}
	if fi, _ := os.Stat(ids[0]); fi.Mode().Perm() != 0700 {
		t.Errorf("respaldo modo %o", fi.Mode().Perm())
	}
	// credencial intacta (bit a bit, modo incluido) y referenciada en su ubicación de v0.1
	if f.read("/etc/secure-executor/brevo-api-key") != keyBefore || f.mode("/etc/secure-executor/brevo-api-key") != 0400 {
		t.Fatal("la credencial de v0.1 debe conservarse tal cual")
	}
	dr := f.read("/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf")
	if !strings.Contains(dr, "LoadCredential=brevo_api_key:/etc/secure-executor/brevo-api-key") || !strings.Contains(dr, "LoadCredential=accounts.json:") {
		t.Fatalf("drop-in:\n%s", dr)
	}
	if f.has("/etc/systemd/system/secure-executor.service.d/override.conf") {
		t.Error("el drop-in de v0.1 debía retirarse (respaldado)")
	}
	// migración: catálogo con «principal», modo compatibilidad de solo lectura y política
	cat := f.read("/etc/secure-executor/accounts.json")
	if !strings.Contains(cat, `"principal"`) || !strings.Contains(cat, `"writes": false`) || !strings.Contains(cat, `"brevo_api_key"`) {
		t.Fatalf("catálogo:\n%s", cat)
	}
	e := newEnv(os.Stdout)
	e.Root, e.NoChown = f.root, true
	if _, _, err := e.validateConfig(); err != nil {
		t.Fatal(err)
	}
	if f.called("systemctl restart") != 1 || !f.active {
		t.Fatalf("reinicio: %v", f.calls)
	}
	if out, err = f.ctl("doctor"); err != nil || strings.Contains(out, "[FAIL]") {
		t.Fatalf("doctor tras actualizar:\n%s", out)
	}
	// rollback: vuelve EXACTAMENTE al estado de v0.1
	out, err = f.ctl("rollback", "--revoke-agents")
	mustOK(t, out, err)
	if d := diffState(antes, f.state()); len(d) != 0 {
		t.Fatalf("tras rollback el árbol difiere de v0.1: %v", d)
	}
	if f.groupHas("claude-worker", "secure-exec") {
		t.Fatal("tras volver a v0.1 el agente NO debe conservar el acceso al socket")
	}
	if !f.active {
		t.Error("el servicio anterior debe seguir activo")
	}
	// el rollback es reversible (respaldo pre-rollback) y la actualización se puede repetir
	if pre, _ := filepath.Glob(f.p("/var/backups/secure-executor/*-pre-rollback")); len(pre) != 1 {
		t.Errorf("respaldo pre-rollback: %v", pre)
	}
	mustOK(t, "", func() error { _, e := f.ctl("upgrade", "--src", f.src); return e }())
	if f.read("/etc/secure-executor/brevo-api-key") != keyBefore {
		t.Fatal("credencial intacta tras la segunda actualización")
	}
}

func TestFalloEnCualquierPasoRestauraElEstadoAnterior(t *testing.T) {
	for _, p := range []string{"after-backup", "after-binaries", "after-config", "after-unit", "after-reload", "health"} {
		t.Run("upgrade/"+p, func(t *testing.T) {
			f := newFx(t, "")
			f.v01()
			antes := f.state()
			key := f.read("/etc/secure-executor/brevo-api-key")
			out, err := f.ctlFail(p, "upgrade", "--src", f.src)
			// o se restauró lo que se alcanzó a cambiar, o no había nada que restaurar (fallo antes de escribir)
			if err == nil || !(strings.Contains(out, "the previous state was restored") || strings.Contains(out, "nothing to restore")) {
				t.Fatalf("%v\n%s", err, out)
			}
			if d := diffState(antes, f.state()); len(d) != 0 {
				t.Fatalf("estado distinto tras el fallo en %s: %v", p, d)
			}
			if f.read("/etc/secure-executor/brevo-api-key") != key {
				t.Fatal("credencial")
			}
			if !f.active {
				t.Error("el servicio anterior debe quedar activo")
			}
		})
		t.Run("install/"+p, func(t *testing.T) {
			f := newFx(t, "")
			// instalación nueva con una credencial v0.1 sobrante, para que llegue a activar
			f.write("/etc/secure-executor/brevo-api-key", "xkeysib-FAKE-v01-0000000000000000000\n", 0400)
			antes := f.state()
			out, err := f.ctlFail(p, "install", "--src", f.src)
			if err == nil {
				t.Fatalf("debía fallar en %s:\n%s", p, out)
			}
			if d := diffState(antes, f.state()); len(d) != 0 {
				t.Fatalf("estado distinto tras el fallo en %s: %v", p, d)
			}
			if f.active || f.enabled {
				t.Error("no debe quedar activo un servicio a medio instalar")
			}
		})
	}
}

func TestValidacionFallidaNoActivaYRestaura(t *testing.T) {
	casos := map[string]func(f *fx){
		"credencial con modo 0644": func(f *fx) { _ = os.Chmod(f.p("/etc/secure-executor/brevo-api-key"), 0644) },
		"política inválida preexistente": func(f *fx) {
			f.write("/etc/secure-executor/policy.json", `{"version":1,"identities":[],"grants":[{"identity":"x"}]}`, 0600)
		},
		"catálogo inválido": func(f *fx) { f.write("/etc/secure-executor/accounts.json", `{"version":9}`, 0600) },
	}
	for n, mut := range casos {
		t.Run(n, func(t *testing.T) {
			f := newFx(t, "")
			f.v01()
			mut(f)
			antes := f.state()
			out, err := f.ctl("upgrade", "--src", f.src)
			if err == nil || !strings.Contains(out, "was restored") {
				t.Fatalf("%v\n%s", err, out)
			}
			if d := diffState(antes, f.state()); len(d) != 0 {
				t.Fatalf("%v", d)
			}
			// único reinicio permitido: el de RECUPERACIÓN del servicio anterior ya restaurado
			if f.called("systemctl restart") != 1 || f.called("systemctl enable") != 0 {
				t.Fatalf("la configuración inválida no se activa: %v", f.calls)
			}
		})
	}
}

func TestDropinConDirectivasDesconocidasAbortaSinCambios(t *testing.T) {
	f := newFx(t, "")
	f.v01()
	f.write("/etc/systemd/system/secure-executor.service.d/override.conf", "[Service]\nLoadCredential=brevo_api_key:/etc/secure-executor/brevo-api-key\nEnvironment=FOO=bar\n", 0644)
	antes := f.state()
	out, err := f.ctl("upgrade", "--src", f.src)
	if err == nil || !strings.Contains(out, "cannot migrate") {
		t.Fatalf("%v\n%s", err, out)
	}
	if d := diffState(antes, f.state()); len(d) != 0 {
		t.Fatal(d)
	}
}

func TestRollbackNoUsaRespaldosDañadosNiCambiaNada(t *testing.T) {
	f := newFx(t, "")
	f.v01()
	mustOK(t, "", func() error { _, e := f.ctl("upgrade", "--src", f.src); return e }())
	ids, _ := filepath.Glob(f.p("/var/backups/secure-executor/*-upgrade"))
	files, _ := filepath.Glob(filepath.Join(ids[0], "files", "*"))
	if len(files) == 0 {
		t.Fatal("sin copias")
	}
	if err := os.WriteFile(files[0], []byte("alterado"), 0600); err != nil {
		t.Fatal(err)
	}
	antes := f.state()
	out, err := f.ctl("rollback", "--backup", filepath.Base(ids[0]))
	if err == nil || !strings.Contains(out, "damaged") {
		t.Fatalf("%v\n%s", err, out)
	}
	if d := diffState(antes, f.state()); len(d) != 0 {
		t.Fatalf("un respaldo dañado no debe cambiar nada: %v", d)
	}
	if out, err = f.ctl("rollback", "--backup", "no-existe"); err == nil {
		t.Fatal("respaldo inexistente")
	}
}

func TestRespaldoNuncaDentroDeUnModuloGo(t *testing.T) {
	f := newFx(t, "")
	mod := filepath.Join(f.root, "proyecto")
	f.write("/proyecto/go.mod", "module example.com/x\n", 0644)
	antes := f.state()
	out, err := f.ctl("--backup-dir", filepath.Join("/proyecto", "backups"), "install", "--src", f.src)
	if err == nil || !strings.Contains(out, "Go module") {
		t.Fatalf("%v\n%s", err, out)
	}
	if d := diffState(antes, f.state()); len(d) != 0 || f.called("groupadd") != 0 {
		t.Fatal("no cambia nada")
	}
	_ = mod
	// el directorio de origen tampoco puede contener los respaldos
	out, err = f.ctl("--backup-dir", strings.TrimPrefix(f.src, f.root)+"/bk", "install", "--src", f.src)
	if err == nil || !strings.Contains(out, "inside the source directory") {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestIdentidadDedicadaConPrivilegiosBloqueaLaInstalacion(t *testing.T) {
	f := newFx(t, "")
	f.appendFile("/etc/passwd", "claude-worker:x:1500:1500::/home/claude-worker:/bin/bash")
	f.appendFile("/etc/group", "claude-worker:x:1500:")
	f.appendFile("/etc/group", "secure-exec:x:953:claude-worker")
	f.appendFile("/etc/group", "secure-exec-admin:x:955:")
	f.addMember("docker", "claude-worker")
	out, err := f.ctl("install", "--src", f.src)
	if err == nil || !strings.Contains(out, "privileged groups") {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.has("/usr/local/libexec/secure-executor") || f.has("/etc/systemd/system/secure-executor.service") {
		t.Fatal("no se instala nada")
	}
	if !contains(newEnvRoot(f).groupsOf("claude-worker"), "docker") {
		t.Fatal("el instalador no modifica membresías existentes")
	}
}

func newEnvRoot(f *fx) *Env { e := newEnv(os.Stdout); e.Root, e.NoChown = f.root, true; return e }

func TestSimulacroNoCambiaNada(t *testing.T) {
	f := newFx(t, "")
	passwd, group := f.read("/etc/passwd"), f.read("/etc/group")
	out, err := f.ctl("--dry-run", "install", "--src", f.src)
	mustOK(t, out, err)
	if !strings.Contains(out, "DRY:") || f.called("groupadd") != 0 || f.called("useradd") != 0 || f.called("systemctl start") != 0 {
		t.Fatalf("dry-run:\n%s\n%v", out, f.calls)
	}
	if f.read("/etc/passwd") != passwd || f.read("/etc/group") != group || f.has("/usr/local/libexec/secure-executor") || f.has("/var/backups/secure-executor") {
		t.Fatal("dry-run no puede crear nada")
	}
	f.v01()
	antes := f.state()
	if out, err = f.ctl("--dry-run", "upgrade", "--src", f.src); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if d := diffState(antes, f.state()); len(d) != 0 {
		t.Fatalf("dry-run de upgrade: %v", d)
	}
}

func TestDesinstalarConservaSecretosSalvoPurgaConfirmada(t *testing.T) {
	f := newFx(t, "")
	f.writeBytes(filepath.Join(f.src, "secure-executor-ctl"), elfBytes(hostMachine()), 0755)
	mustOK(t, "", func() error { _, e := f.ctl("install", "--src", f.src); return e }())
	mustOK(t, "", func() error {
		_, e := f.ctl("account", "add", "--alias", "tienda-a", "--key-file", f.key("a"), "--apply")
		return e
	}())
	f.write("/var/lib/secure-executor/audit.jsonl", "{}\n", 0600)
	cred := f.read("/etc/secure-executor/credentials/brevo_tienda_a")
	out, err := f.ctl("uninstall")
	mustOK(t, out, err)
	for _, p := range []string{"/usr/local/bin/secure-exec", "/usr/local/libexec/secure-executor", "/etc/systemd/system/secure-executor.service"} {
		if f.has(p) {
			t.Errorf("%s debía retirarse", p)
		}
	}
	if !f.has("/usr/local/sbin/secure-executor-ctl") || f.read("/etc/secure-executor/credentials/brevo_tienda_a") != cred || !f.has("/etc/secure-executor/policy.json") || !f.has("/var/lib/secure-executor/audit.jsonl") {
		t.Fatal("la desinstalación normal conserva credenciales, configuración y estado")
	}
	if !strings.Contains(out, "KEPT") || f.called("systemctl stop") == 0 {
		t.Fatal(out)
	}
	// reinstalar y comprobar que la purga exige confirmación explícita
	mustOK(t, "", func() error { _, e := f.ctl("install", "--src", f.src); return e }())
	if out, err = f.ctl("uninstall", "--purge-secrets"); err == nil || !strings.Contains(out, "DELETE-SECRETS") {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err = f.ctl("uninstall", "--purge-secrets", "--confirm-purge", "si"); err == nil {
		t.Fatal("confirmación incorrecta")
	}
	if !f.has("/etc/secure-executor/credentials/brevo_tienda_a") || !f.has("/usr/local/libexec/secure-executor") {
		t.Fatal("sin confirmación no se toca nada")
	}
	out, err = f.ctl("uninstall", "--purge-secrets", "--confirm-purge", "DELETE-SECRETS")
	mustOK(t, out, err)
	if f.has("/etc/secure-executor") || f.has("/var/lib/secure-executor") {
		t.Fatal("la purga confirmada elimina configuración y estado")
	}
	// y aun así los respaldos conservan las credenciales (modo 0600, directorio 0700)
	found := false
	ms, _ := filepath.Glob(f.p("/var/backups/secure-executor/*/files/*brevo_tienda_a"))
	for _, m := range ms {
		if b, _ := os.ReadFile(m); string(b) == cred {
			found = true
		}
	}
	if !found {
		t.Fatal("los respaldos deben conservar la credencial tras la purga")
	}
}

func TestDoctorDetectaDesviaciones(t *testing.T) {
	base := func(t *testing.T) *fx {
		f := newFx(t, "")
		mustOK(t, "", func() error { _, e := f.ctl("install", "--src", f.src); return e }())
		mustOK(t, "", func() error {
			_, e := f.ctl("account", "add", "--alias", "tienda-a", "--key-file", f.key("a"), "--apply")
			return e
		}())
		if out, err := f.ctl("doctor"); err != nil {
			t.Fatalf("base limpia:\n%s", out)
		}
		return f
	}
	casos := []struct {
		n   string
		mut func(f *fx)
		id  string
		st  string
	}{
		{"credencial 0644", func(f *fx) { _ = os.Chmod(f.p("/etc/secure-executor/credentials/brevo_tienda_a"), 0644) }, "D10", "FAIL"},
		{"worker en wheel", func(f *fx) { f.addMember("wheel", "claude-worker") }, "D14", "FAIL"},
		{"worker en docker", func(f *fx) { f.addMember("docker", "claude-worker") }, "D18", "FAIL"},
		{"worker en el grupo administrativo", func(f *fx) { f.addMember("secure-exec-admin", "claude-worker") }, "D19", "FAIL"},
		{"unidad sin endurecimiento", func(f *fx) {
			f.write("/etc/systemd/system/secure-executor.service", strings.ReplaceAll(unitText(defaultNames()), "NoNewPrivileges=yes\n", ""), 0644)
		}, "D03", "FAIL"},
		{"unidad con ruta personal", func(f *fx) {
			f.write("/etc/systemd/system/secure-executor.service", unitText(defaultNames())+"# /home/operator/x\n", 0644)
		}, "D05", "FAIL"},
		{"sin LoadCredential de una cuenta", func(f *fx) {
			f.write("/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf", "[Service]\n", 0644)
		}, "D12", "FAIL"},
		{"binario escribible por otros", func(f *fx) { _ = os.Chmod(f.p("/usr/local/libexec/secure-executor"), 0777) }, "D02", "FAIL"},
		{"directorio de configuración abierto", func(f *fx) { _ = os.Chmod(f.p("/etc/secure-executor"), 0755) }, "D07", "FAIL"},
		{"home personal legible", func(f *fx) { _ = os.Chmod(f.p("/home/operator"), 0755) }, "D24", "WARN"},
		{"directorio de respaldos abierto", func(f *fx) { _ = os.Chmod(f.p("/var/backups/secure-executor"), 0755) }, "D26", "FAIL"},
		{"agente es una cuenta personal", func(f *fx) {
			p := f.read("/etc/secure-executor/policy.json")
			f.write("/etc/secure-executor/policy.json", strings.Replace(p, `"uid": 1001`, `"uid": 1000`, 1), 0600)
		}, "D14", "FAIL"},
		{"directorio administrativo abierto (en ejecución)", func(f *fx) { _ = os.Chmod(f.p("/run/secure-executor-admin"), 0755) }, "D29c", "FAIL"},
		{"socket del agente abierto a todos (en ejecución)", func(f *fx) { _ = os.Chmod(f.p(agentSocket), 0666) }, "D29b", "FAIL"},
	}
	for _, c := range casos {
		t.Run(c.n, func(t *testing.T) {
			f := base(t)
			c.mut(f)
			out, _ := f.ctl("doctor")
			if !strings.Contains(out, "["+c.st+" ] "+c.id) && !strings.Contains(out, "["+c.st+"] "+c.id) {
				t.Fatalf("esperaba %s %s:\n%s", c.st, c.id, out)
			}
		})
	}
}

func TestUnidadGeneradaEsLaDelRepositorio(t *testing.T) {
	want := unitText(defaultNames())
	got, err := os.ReadFile("../../install/systemd/secure-executor.service")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatal("install/systemd/secure-executor.service no coincide con `secure-executor-ctl print-unit`; regénérelo")
	}
	for _, d := range requiredUnitDirectives {
		if !strings.Contains(want, "\n"+d+"\n") {
			t.Errorf("falta %s", d)
		}
	}
	for _, bad := range []string{"/home/", "User=root", "LoadCredential=", "docker", "wheel"} {
		if strings.Contains(want, bad) {
			t.Errorf("la unidad no debe contener %q", bad)
		}
	}
	// la validación previa vive en el drop-in gestionado (con o sin catálogo de conexiones) y usa %d, no rutas personales
	base := dropinText([]credLine{{"accounts.json", pathAccounts}, {"policy.json", pathPolicy}})
	if !strings.Contains(base, "ExecStartPre="+pathExec+" check-config %d/accounts.json %d/policy.json\n") || strings.Contains(base, "connections.json") {
		t.Errorf("ExecStartPre de validación sin conexiones:\n%s", base)
	}
	withConns := dropinText([]credLine{{"accounts.json", pathAccounts}, {"policy.json", pathPolicy}, {"connections.json", pathConns}})
	if !strings.Contains(withConns, "check-config %d/accounts.json %d/policy.json %d/connections.json\n") {
		t.Errorf("ExecStartPre de validación con conexiones:\n%s", withConns)
	}
	if strings.Contains(want, "ExecStartPre") {
		t.Error("la unidad base ya no declara ExecStartPre")
	}
}

func TestSystemdAnalyzeSecurityExposicion(t *testing.T) {
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		t.Skip("systemd-analyze no disponible")
	}
	dir := t.TempDir()
	unit := filepath.Join(dir, "secure-executor.service")
	if err := os.WriteFile(unit, []byte(unitText(defaultNames())), 0644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("systemd-analyze", "security", "--offline=true", "--no-pager", unit).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "Overall exposure level") {
		t.Skipf("systemd-analyze security no admite --offline: %v\n%s", err, out)
	}
	t.Logf("%s", out[max(0, len(out)-200):])
	if !strings.Contains(string(out), "Overall exposure level") {
		t.Skip("sin resumen")
	}
	if strings.Contains(string(out), "UNSAFE") || strings.Contains(string(out), "EXPOSED") {
		t.Fatalf("exposición demasiado alta:\n%s", out)
	}
}

func TestComandoDelWorkerAislaLaSesion(t *testing.T) {
	c := workerCommand(defaultNames(), "/opt/claude/bin/claude", "/home/claude-worker/proyectos/app")
	for _, w := range []string{"systemd-run --pty", "--uid=claude-worker", "--gid=claude-worker", "ProtectHome=tmpfs", "BindPaths=/home/claude-worker", "NoNewPrivileges=yes", "CapabilityBoundingSet=", "--working-directory=/home/claude-worker/proyectos/app", "-- /opt/claude/bin/claude"} {
		if !strings.Contains(c, w) {
			t.Errorf("falta %q:\n%s", w, c)
		}
	}
	if strings.Contains(c, "/home/operator") || strings.Contains(c, "SUDO_USER") || strings.Contains(c, "--setenv=HOME=/home/operator") {
		t.Error("el comando no debe depender de la cuenta personal")
	}
}

// El binario REAL con --root jamás ejecuta órdenes del sistema anfitrión.
func TestBinarioCompiladoNoTocaElAnfitrionConRaizDeEnsayo(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "ctl")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	f := newFx(t, "")
	passwd, group := f.read("/etc/passwd"), f.read("/etc/group")
	// con identidades: se niega (no ejecuta groupadd/useradd reales)
	out, err := exec.Command(bin, "--root", f.root, "install", "--src", f.src).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "is not run on the real system") {
		t.Fatalf("debía negarse a ejecutar órdenes del sistema:\n%s", out)
	}
	if f.has("/usr/local/libexec/secure-executor") {
		t.Fatal("no se instala nada")
	}
	// sin identidades: instala solo dentro de la raíz de ensayo
	out, err = exec.Command(bin, "--root", f.root, "install", "--src", f.src, "--no-identities").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !f.has("/usr/local/libexec/secure-executor") || f.read("/etc/passwd") != passwd || f.read("/etc/group") != group {
		t.Fatal("instala solo en la raíz de ensayo")
	}
	if _, err := os.Stat("/usr/local/sbin/secure-executor-ctl"); err == nil {
		t.Log("(el sistema real tiene secure-executor-ctl: no por esta prueba)")
	}
	// códigos de salida
	if err := exec.Command(bin, "--root", f.root, "doctor").Run(); err == nil {
		t.Error("doctor con FAIL debe salir distinto de 0")
	}
	if err := exec.Command(bin, "--root", f.root, "orden-inexistente").Run(); err == nil {
		t.Error("orden desconocida")
	}
}

// Hallazgo de F5 con systemd real: tras varios fallos systemd limita los arranques y la
// recuperación fallaba; y un kill -9 a mitad de una escritura deja temporales.
func TestRecuperacionReiniciaContadorDeFallosYLimpiaTemporales(t *testing.T) {
	f := newFx(t, "")
	f.v01()
	mustOK(t, "", func() error { _, e := f.ctl("upgrade", "--src", f.src); return e }())
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	// residuos de una instalación interrumpida
	f.write("/usr/local/bin/.secure-exec.secexctl-tmp", "parcial", 0600)
	f.write("/etc/secure-executor/.policy.json.secexctl-tmp", "parcial", 0600)
	out, err := f.ctl("rollback", "--revoke-agents")
	mustOK(t, out, err)
	if f.has("/usr/local/bin/.secure-exec.secexctl-tmp") || f.has("/etc/secure-executor/.policy.json.secexctl-tmp") {
		t.Fatal("los temporales de una ejecución interrumpida deben limpiarse al restaurar")
	}
	var iReset, iRestart = -1, -1
	for i, c := range f.calls {
		if c == "systemctl reset-failed secure-executor.service" && iReset < 0 {
			iReset = i
		}
		if c == "systemctl restart secure-executor.service" && iRestart < 0 {
			iRestart = i
		}
	}
	if iReset < 0 || iRestart < 0 || iReset > iRestart {
		t.Fatalf("debe reiniciar el contador de fallos ANTES de reiniciar: %v", f.calls)
	}
}

func TestAccountAddAprobadoresAdicionales(t *testing.T) {
	f := newFx(t, "")
	mustOK(t, "", func() error { _, e := f.ctl("install", "--src", f.src); return e }())
	f.appendFile("/etc/passwd", "oper:x:1100:1100::/home/oper:/bin/bash")
	f.appendFile("/etc/group", "oper:x:1100:")
	out, err := f.ctl("account", "add", "--alias", "tienda-a", "--key-file", f.key("a"), "--approver", "oper")
	mustOK(t, out, err)
	pol := f.read("/etc/secure-executor/policy.json")
	if !strings.Contains(pol, `"oper"`) || strings.Count(pol, `"operations.approve"`) != 1 || strings.Contains(pol, `"root"`) { // aprobadores explícitos sustituyen al valor por defecto (root)
		t.Fatalf("aprobadores:\n%s", pol)
	}
	// el aprobador no puede ser el UID del agente ni un usuario inexistente
	if out, err = f.ctl("account", "add", "--alias", "tienda-b", "--key-file", f.key("b"), "--approver", "claude-worker"); err == nil || !strings.Contains(out, "same UID") {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err = f.ctl("account", "add", "--alias", "tienda-b", "--key-file", f.key("b"), "--approver", "fantasma"); err == nil {
		t.Fatalf("aprobador inexistente: %s", out)
	}
}
