// secure-executor-ctl (secexctl): instalación, actualización, diagnóstico, recuperación y
// desinstalación portables de Secure Executor (Manjaro y Ubuntu 24.04 LTS).
//
// Principios:
//   - Nada depende de rutas personales; todas las rutas son del sistema (FHS) y se resuelven
//     bajo --root (por defecto "/"), lo que permite ensayar en un directorio aislado.
//   - Con --root distinto de "/" NUNCA se invoca el systemctl real (solo con un ejecutor inyectado).
//   - Toda operación que cambia el sistema hace primero un respaldo verificable (manifiesto con
//     SHA-256) FUERA del módulo Go, valida la configuración antes de activar y, ante cualquier
//     error parcial, restaura automáticamente el estado anterior.
//   - Las credenciales nunca se borran ni se sobrescriben sin copia; la desinstalación las
//     conserva salvo orden administrativa explícita y confirmada.
//   - Ninguna orden imprime ni lee el contenido de las claves salvo `account add`, que solo las
//     copia a un archivo 0600.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// toolVersion se fija en la compilación del release (-ldflags "-X main.toolVersion=…").
var toolVersion = "0.3.0-rc2"

// Rutas del sistema (relativas a Root).
const (
	pathCLI       = "/usr/local/bin/secure-exec"
	pathAdmin     = "/usr/local/bin/secure-exec-admin"
	pathExec      = "/usr/local/libexec/secure-executor"
	pathCtl       = "/usr/local/sbin/secure-executor-ctl"
	pathUnit      = "/etc/systemd/system/secure-executor.service"
	pathDropinDir = "/etc/systemd/system/secure-executor.service.d"
	managedDropin = "50-secexctl-credentials.conf"
	cfgDir        = "/etc/secure-executor"
	credDir       = "/etc/secure-executor/credentials"
	pathAccounts  = "/etc/secure-executor/accounts.json"
	pathPolicy    = "/etc/secure-executor/policy.json"
	pathV01Key    = "/etc/secure-executor/brevo-api-key"
	stateDir      = "/var/lib/secure-executor"
	defaultBackup = "/var/backups/secure-executor"
	agentSocket   = "/run/secure-executor/executor.sock"
)

// Names agrupa las identidades del sistema (configurables).
type Names struct {
	Svc      string // usuario del servicio
	AgentGrp string // grupo del socket del agente
	AdminGrp string // grupo del socket administrativo
	Worker   string // identidad dedicada de Claude Code
}

func defaultNames() Names {
	return Names{Svc: "brevo-svc", AgentGrp: "secure-exec", AdminGrp: "secure-exec-admin", Worker: "claude-worker"}
}

type Env struct {
	Root string
	// RetireCreds: nombres de credencial cuyas líneas LoadCredential NO deben conservarse como «ajenas al catálogo» al regenerar el
	// drop-in (ADM-006: la credencial anterior deja de cargarse antes de retirar su archivo).
	RetireCreds []string
	DryRun      bool
	Out         io.Writer
	Run         func(name string, args ...string) (string, error)
	Now         func() time.Time
	NoChown     bool
	NoSystemd   bool
	BackupDir   string // ruta del sistema (relativa a Root)
	Fail        string // punto de fallo inyectado (pruebas)
	Names       Names
	HealthFn    func() error
	HealthTO    time.Duration
	Platform    string // anula la detección ("manjaro", "ubuntu-24.04", …) solo para pruebas/ensayos
	AllowPlat   bool
	// ConfirmYesNo: confirm reviewed changes with [s/N] instead of the typed phrase, except escalations (--confirm yes-no).
	ConfirmYesNo bool
	// Context: "host" (native install, systemd) or "container" (run through «podman exec» by a launcher).
	Context string
	// ProcRoot: directorio tipo /proc con las credenciales EFECTIVAS de los procesos ("" = /proc
	// real, o <raíz>/proc con una raíz de ensayo).
	ProcRoot string
	// NSSGroups devuelve los GID efectivos de un usuario según NSS (getgrouplist), no solo el
	// archivo /etc/group. nil → en el sistema real se usa «id -G»; en una raíz de ensayo se omite.
	NSSGroups func(user string) ([]int, error)
	// Autorización de las órdenes administrativas de conexiones: EUID (nil → os.Geteuid), SudoUID (SUDO_UID de quien invoca)
	// y EnforceAdmin (exige euid 0 también con una raíz de ensayo; solo pruebas).
	// CheckConfigFn sustituye la ejecución real de «check-config» del ejecutable restaurado (pruebas).
	CheckConfigFn func(execPath string, args []string) error
	EUID          func() int
	SudoUID       string
	EnforceAdmin  bool
	// OpenTerm abre el terminal interactivo del operador (nil → openTTY(TTYPath)). Solo las pruebas lo sustituyen.
	OpenTerm func() (terminal, error)
	TTYPath  string
}

func newEnv(out io.Writer) *Env {
	return &Env{Root: "/", Out: out, Run: execRun, Now: time.Now, Names: defaultNames(), BackupDir: defaultBackup, HealthTO: 20 * time.Second,
		NoChown: os.Geteuid() != 0, SudoUID: os.Getenv("SUDO_UID")}
}

func execRun(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (e *Env) P(p string) string { return filepath.Join(e.Root, p) }

func (e *Env) logf(f string, a ...any) { fmt.Fprintf(e.Out, f+"\n", a...) }

func (e *Env) step(f string, a ...any) { e.logf("• "+f, a...) }

// fp devuelve un error si el punto de fallo inyectado coincide (solo pruebas).
func (e *Env) fp(name string) error {
	if e.Fail == name {
		return fmt.Errorf("injected failure at %q", name)
	}
	return nil
}

func (e *Env) real() bool { return filepath.Clean(e.Root) == "/" }

// ---------- sistema de archivos ----------

func sha256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// writeAtomic escribe data en abs (temporal en el mismo directorio + fsync + rename).
func (e *Env) writeAtomic(sysPath string, data []byte, mode os.FileMode) error {
	if e.DryRun {
		e.logf("DRY: write %s (%o, %d bytes)", sysPath, mode, len(data))
		return nil
	}
	abs := e.P(sysPath)
	dirMode := os.FileMode(0755)
	if strings.HasPrefix(sysPath, cfgDir+"/") { // configuración, credenciales y wallets: nunca un directorio abierto
		dirMode = 0700
	}
	if err := os.MkdirAll(filepath.Dir(abs), dirMode); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(abs), "."+filepath.Base(abs)+".secexctl-tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, mode)
	}
	if err == nil && !e.NoChown {
		err = os.Chown(tmp, 0, 0)
	}
	if err == nil {
		err = os.Rename(tmp, abs)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (e *Env) mkdir(sysPath string, mode os.FileMode) error {
	if e.DryRun {
		e.logf("DRY: create directory %s (%o)", sysPath, mode)
		return nil
	}
	abs := e.P(sysPath)
	if err := os.MkdirAll(abs, mode); err != nil {
		return err
	}
	if err := os.Chmod(abs, mode); err != nil {
		return err
	}
	if !e.NoChown {
		return os.Chown(abs, 0, 0)
	}
	return nil
}

func (e *Env) remove(sysPath string) error {
	if e.DryRun {
		e.logf("DRY: remove %s", sysPath)
		return nil
	}
	err := os.Remove(e.P(sysPath))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (e *Env) exists(sysPath string) bool {
	_, err := os.Lstat(e.P(sysPath))
	return err == nil
}

func (e *Env) read(sysPath string) ([]byte, error) { return os.ReadFile(e.P(sysPath)) }

// systemctl ejecuta systemctl SOLO en el sistema real (o con un ejecutor inyectado).
func (e *Env) systemctl(args ...string) (string, error) {
	if e.DryRun {
		e.logf("DRY: systemctl %s", strings.Join(args, " "))
		return "", nil
	}
	if e.NoSystemd {
		e.logf("  (no systemd: «systemctl %s» skipped)", strings.Join(args, " "))
		return "", nil
	}
	return e.Run("systemctl", args...)
}

// ---------- instantánea del árbol (pruebas y verificación) ----------

type fileSnap struct {
	Mode   fs.FileMode
	SHA256 string
}

// treeSnapshot devuelve ruta → (modo, hash) de todo lo que hay bajo root (sin seguir enlaces).
func treeSnapshot(root string) (map[string]fileSnap, error) {
	out := map[string]fileSnap{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		info, err := d.Info()
		if err != nil {
			return err
		}
		fs := fileSnap{Mode: info.Mode()}
		if info.Mode().IsRegular() {
			if fs.SHA256, err = sha256File(p); err != nil {
				return err
			}
		}
		out[rel] = fs
		return nil
	})
	return out, err
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
