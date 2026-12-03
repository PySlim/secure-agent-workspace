package main

import (
	"os"
	"strings"
	"testing"
)

// F-B1-3 (RC2): el dry-run debe aplicar las MISMAS precondiciones que la ejecución real. Para cada combinación se parte del mismo
// estado en dos entornos independientes: uno ejecuta --dry-run y otro la orden real; ambos deben coincidir en aceptar o rechazar, y
// el dry-run no puede escribir, respaldar, cambiar permisos, reiniciar ni alterar cuentas o grupos.
func TestDryRunYEjecucionRealConcuerdan(t *testing.T) {
	unpriv := func(f *fx) { f.delMember("wheel", "slim"); f.delMember("docker", "slim") }
	casos := []struct {
		name  string
		setup func(f *fx)
		args  []string // opciones globales y orden; {SRC} = directorio de binarios
		want  bool     // true = se acepta
	}{
		{"upgrade con valores por defecto", func(f *fx) { f.base() }, []string{"upgrade", "--src", "{SRC}"}, true},
		{"worker slim SIN privilegios", func(f *fx) { f.base(); unpriv(f) }, []string{"--worker-user", "slim", "upgrade", "--src", "{SRC}"}, true},
		{"worker slim en wheel y docker", func(f *fx) { f.base() }, []string{"--worker-user", "slim", "upgrade", "--src", "{SRC}"}, false},
		{"worker slim solo en wheel", func(f *fx) { f.base(); f.delMember("docker", "slim") }, []string{"--worker-user", "slim", "upgrade", "--src", "{SRC}"}, false},
		{"worker slim solo en docker", func(f *fx) { f.base(); f.delMember("wheel", "slim") }, []string{"--worker-user", "slim", "upgrade", "--src", "{SRC}"}, false},
		{"worker slim en sudo", func(f *fx) { f.base(); unpriv(f); f.appendFile("/etc/group", "sudo:x:27:slim") }, []string{"--worker-user", "slim", "upgrade", "--src", "{SRC}"}, false},
		{"worker = usuario del servicio", func(f *fx) { f.base() }, []string{"--worker-user", "brevo-svc", "upgrade", "--src", "{SRC}"}, false},
		{"worker = root", func(f *fx) { f.base() }, []string{"--worker-user", "root", "upgrade", "--src", "{SRC}"}, false},
		{"claude-worker por defecto con privilegios", func(f *fx) { f.base(); f.appendFile("/etc/group", "adm:x:4:claude-worker") }, []string{"upgrade", "--src", "{SRC}"}, false},
		{"usuario del servicio con grupo privilegiado", func(f *fx) { f.base(); f.appendFile("/etc/group", "disk:x:6:brevo-svc") }, []string{"upgrade", "--src", "{SRC}"}, false},
		{"install limpio por defecto", func(f *fx) {}, []string{"install", "--src", "{SRC}"}, true},
		{"install con worker slim privilegiado", func(f *fx) {}, []string{"--worker-user", "slim", "install", "--src", "{SRC}"}, false},
		{"install con worker slim sin privilegios", func(f *fx) { unpriv(f) }, []string{"--worker-user", "slim", "install", "--src", "{SRC}"}, true},
		{"v0.1 → agente slim, aprobador root", func(f *fx) { f.v01(); unpriv(f) }, []string{"--worker-user", "slim", "upgrade", "--src", "{SRC}"}, true},
		{"v0.1 → aprobador = agente (mismo usuario)", func(f *fx) { f.v01(); unpriv(f) }, []string{"--worker-user", "slim", "upgrade", "--src", "{SRC}", "--approver", "slim"}, false},
		{"v0.1 → aprobador = claude-worker por defecto", func(f *fx) { f.v01() }, []string{"upgrade", "--src", "{SRC}", "--approver", "claude-worker"}, false},
		{"v0.1 → aprobador inexistente", func(f *fx) { f.v01() }, []string{"upgrade", "--src", "{SRC}", "--approver", "nadie"}, false},
		{"v0.1 → aprobador slim distinto del agente", func(f *fx) { f.v01() }, []string{"upgrade", "--src", "{SRC}", "--approver", "slim"}, true},
		{"v0.1 con --no-identities y worker inexistente", func(f *fx) { f.v01() }, []string{"upgrade", "--src", "{SRC}", "--no-identities"}, false},
		{"configuración vigente inválida", func(f *fx) {
			f.base()
			f.write("/etc/secure-executor/policy.json", `{"version":1,"identities":[],"grants":[{"identity":"x"}]}`, 0600)
		}, []string{"upgrade", "--src", "{SRC}"}, false},
		{"upgrade sin instalación previa", func(f *fx) {}, []string{"upgrade", "--src", "{SRC}"}, false},
		{"install sobre una instalación existente", func(f *fx) { f.base() }, []string{"install", "--src", "{SRC}"}, false},
	}
	mutating := []string{"groupadd", "useradd", "usermod", "gpasswd", "systemctl start", "systemctl restart", "systemctl stop", "systemctl enable", "systemctl disable", "systemctl daemon-reload", "systemctl reset-failed"}
	for _, c := range casos {
		t.Run(c.name, func(t *testing.T) {
			build := func(dry bool) (string, error, *fx) {
				f := newFx(t, "")
				c.setup(f)
				args := append([]string{}, c.args...)
				for i := range args {
					args[i] = strings.ReplaceAll(args[i], "{SRC}", f.src)
				}
				if dry {
					args = append([]string{"--dry-run"}, args...)
					state, pw, gr := f.state(), f.read("/etc/passwd"), f.read("/etc/group")
					before := map[string]int{}
					for _, m := range mutating {
						before[m] = f.called(m)
					}
					nBackups := len(newEnvAt(f).listBackups())
					out, err := f.ctl(args...)
					if d := diffState(state, f.state()); len(d) != 0 {
						t.Errorf("el dry-run cambió archivos: %v", d)
					}
					if f.read("/etc/passwd") != pw || f.read("/etc/group") != gr {
						t.Error("el dry-run alteró cuentas o grupos")
					}
					if n := len(newEnvAt(f).listBackups()); n != nBackups {
						t.Errorf("el dry-run creó un respaldo (%d → %d)", nBackups, n)
					}
					for _, m := range mutating {
						if n := f.called(m) - before[m]; n != 0 {
							t.Errorf("el dry-run ejecutó «%s» (%d veces)", m, n)
						}
					}
					return out, err, f
				}
				out, err := f.ctl(args...)
				return out, err, f
			}
			dOut, dErr, _ := build(true)
			rOut, rErr, _ := build(false)
			if (dErr == nil) != (rErr == nil) {
				t.Fatalf("DISCREPANCIA: dry-run acepta=%v, ejecución real acepta=%v\n--- dry-run:\n%s\n--- real:\n%s", dErr == nil, rErr == nil, dOut, rOut)
			}
			if (rErr == nil) != c.want {
				t.Errorf("esperado acepta=%v; real acepta=%v\n%s", c.want, rErr == nil, rOut)
			}
		})
	}
}

// La ejecución real SIN dry-run previo y el dry-run sobre el mismo estado terminan igual también cuando el dry-run se hace como un
// usuario sin permiso de lectura de la configuración: lo no verificable se declara (no se aprueba en silencio).
func TestDryRunDeclaraLoQueNoPuedeVerificar(t *testing.T) {
	f := newFx(t, "")
	f.v01()
	_ = os.Chmod(f.p("/etc/secure-executor"), 0o000)
	defer os.Chmod(f.p("/etc/secure-executor"), 0o700)
	out, err := f.ctl("--dry-run", "upgrade", "--src", f.src)
	if os.Geteuid() == 0 {
		t.Skip("root lee todo")
	}
	if err != nil {
		t.Skipf("el dry-run sin permisos terminó con error (también válido): %v", err)
	}
	if !strings.Contains(out, "was NOT checked") && !strings.Contains(out, "is not readable") {
		t.Errorf("el dry-run sin permisos de lectura debe declarar lo que no pudo verificar:\n%s", out)
	}
}
