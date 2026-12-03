package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Auditoría, endurecimiento y comprobaciones comunes de TODAS las órdenes administrativas interactivas (connection apply, change apply).
//
// Resultados registrados: started (se va a escribir) · applied · noop · cancelled (el operador no confirmó o interrumpió) ·
// denied (rechazada por validación o permisos antes de escribir) · failed (falló al escribir; se restauró el estado previo).

const auditFile = "connection-admin.log"

type adminAudit struct {
	Time             string   `json:"time"`
	Event            string   `json:"event"`
	Outcome          string   `json:"outcome"`
	Error            string   `json:"error,omitempty"`
	Kind             string   `json:"kind,omitempty"`
	Alias            string   `json:"alias,omitempty"`
	Engine           string   `json:"engine,omitempty"`
	Environment      string   `json:"environment,omitempty"`
	Identity         string   `json:"identity,omitempty"`
	WriteUser        string   `json:"write_user,omitempty"`
	ReadUser         string   `json:"read_user,omitempty"`
	PreviousReadUser string   `json:"previous_read_user,omitempty"`
	Granted          []string `json:"granted,omitempty"`
	Revoked          []string `json:"revoked,omitempty"`
	ProposalSHA256   string   `json:"proposal_sha256,omitempty"`
	EffectiveUID     int      `json:"effective_uid"`
	ReportedSudoUID  string   `json:"reported_sudo_uid,omitempty"`  // contexto, NO prueba de intervención humana
	ReportedSudoUser string   `json:"reported_sudo_user,omitempty"` // contexto, NO prueba de intervención humana
	Interactive      bool     `json:"interactive"`
}

// errCancelled marca que el operador no confirmó (frase incorrecta, EOF, interrupción): se audita como «cancelled».
var errCancelled = errors.New("cancelled")

func cancelled(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errCancelled, fmt.Sprintf(format, a...))
}

func isCancel(err error) bool {
	return errors.Is(err, errCancelled) || errors.Is(err, errInterrupted) || errors.Is(err, io.EOF)
}

func (e *Env) auditPath() string { return filepath.Join(e.P(e.BackupDir), auditFile) }

func (e *Env) openAudit() (*os.File, error) {
	p := e.auditPath()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("not a regular file")
	}
	return f, nil
}

// auditPreflight comprueba que el registro es escribible: si no lo es, la operación NO se aplica (fallo cerrado).
func (e *Env) auditPreflight() error {
	if e.DryRun {
		return nil
	}
	f, err := e.openAudit()
	if err != nil {
		return fmt.Errorf("audit unavailable (%s): nothing is applied: %w", filepath.Base(e.auditPath()), unwrapPath(err))
	}
	return f.Close()
}

// auditWrite añade una línea JSON (sin contraseñas ni material).
func (e *Env) auditWrite(a *adminAudit) error {
	if e.DryRun || a == nil {
		return nil
	}
	a.Time = e.Now().UTC().Format("2006-01-02T15:04:05Z")
	if a.Event == "" {
		a.Event = "connection.apply"
	}
	a.EffectiveUID = os.Geteuid()
	if e.EUID != nil {
		a.EffectiveUID = e.EUID()
	}
	a.Interactive = true
	a.ReportedSudoUID, a.ReportedSudoUser = e.SudoUID, clean(os.Getenv("SUDO_USER"), 64)
	a.Error = clean(a.Error, 300)
	b, _ := json.Marshal(a)
	f, err := e.openAudit()
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// logAdmin registra el resultado final; si no puede, lo dice (la operación ya ocurrió) pero no inventa un fallo.
func (e *Env) logAdmin(a *adminAudit) {
	if err := e.auditWrite(a); err != nil && !e.DryRun {
		e.logf("WARNING: could not record the result in the audit (%v): check %s", unwrapPath(err), filepath.Base(e.auditPath()))
	}
}

// hardenProcess impide volcados de memoria y que otros procesos con el mismo UID lo inspeccionen mientras maneja contraseñas.
func hardenProcess() {
	const prSetDumpable = 4
	_, _, _ = syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0)
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
}

func isDumpable() bool {
	const prGetDumpable = 3
	r, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	return r == 1
}

// safeMaterialPath: la ruta del material (CA, certificados, claves, wallet) que teclea el operador debe ser absoluta, limpia
// y no atravesar ningún enlace simbólico (root no debe ser desviado a otro archivo por un enlace plantado).
func safeMaterialPath(p string) error {
	if p == "" {
		return errors.New("empty path")
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return errors.New("the path must be absolute and clean (no «..», «.», duplicate slashes or trailing «/»)")
	}
	cur := "/"
	for _, part := range splitPath(p) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("cannot check %s: %w", filepath.Base(cur), unwrapPath(err))
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("the path goes through a symbolic link (%s): give the real path", filepath.Base(cur))
		}
	}
	return nil
}

func splitPath(p string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(p); i++ {
		if i == len(p) || p[i] == '/' {
			if i > start {
				out = append(out, p[start:i])
			}
			start = i + 1
		}
	}
	return out
}
