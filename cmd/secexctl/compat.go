package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// v2Marker aparece en el texto de uso de un secure-executor que entiende la política v2 y el catálogo de conexiones (v0.3+);
// un ejecutable v0.2 no lo contiene. Es la forma de saber, sin ejecutarlo, qué formatos de configuración puede leer.
var v2Marker = []byte("[CONNECTIONS.json]")

// fileSupportsV2 indica si el ejecutable de la ruta real dada entiende política v2 y conexiones.
func fileSupportsV2(abs string) (bool, error) {
	f, err := os.Open(abs)
	if err != nil {
		return false, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<20))
	if err != nil {
		return false, err
	}
	return bytes.Contains(b, v2Marker), nil
}

// storedFile devuelve el contenido de un archivo tal como quedó en el respaldo (nil si no existía).
func (b *backup) storedFile(sysPath string) ([]byte, bool, error) {
	for _, it := range b.M.Items {
		if it.Path == sysPath {
			if !it.Exists {
				return nil, false, nil
			}
			data, err := os.ReadFile(filepath.Join(b.Dir, it.Stored))
			return data, true, err
		}
	}
	return nil, false, nil
}

// policyVersionOf lee solo el campo «version» de una política.
func policyVersionOf(data []byte) int {
	var v struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(data, &v) != nil {
		return -1
	}
	return v.Version
}

// rollbackCompat impide restaurar una configuración que el ejecutable restaurado no puede leer: un servicio v0.2 no entiende la
// política v2 ni connections.json, y arrancaría con una política que rechaza (o, peor, ignoraría permisos). No cambia nada.
func (e *Env) rollbackCompat(b *backup) error {
	exe, hasExe, err := b.storedFile(pathExec)
	if err != nil {
		return fmt.Errorf("cannot read the backup's executable: %w", err)
	}
	if !hasExe {
		return nil // se vuelve a «no instalado»: no hay servicio que arrancar
	}
	if bytes.Contains(exe, v2Marker) {
		return nil // el ejecutable restaurado entiende v2
	}
	var why []string
	if pol, ok, _ := b.storedFile(pathPolicy); ok {
		if v := policyVersionOf(pol); v != 1 {
			why = append(why, fmt.Sprintf("the backup contains a v%d policy (v0.2 only understands v1)", v))
		}
	}
	if _, ok, _ := b.storedFile(pathConns); ok {
		why = append(why, "the backup contains connections.json (v0.2 does not know it)")
	}
	if len(why) > 0 {
		return fmt.Errorf("rollback BLOCKED: configuration incompatible with the executable that would be restored (%v). Choose a backup from before the v2 migration (rollback --list); nothing was changed", why)
	}
	return nil
}

// verifyRestoredConfig ejecuta el «check-config» del ejecutable RESTAURADO sobre la configuración restaurada, ANTES de arrancarlo.
// Solo se ejecuta en el sistema real (o con un verificador inyectado): con una raíz de ensayo los binarios no son ejecutables.
func (e *Env) verifyRestoredConfig() error {
	if e.DryRun || !e.exists(pathExec) || !e.exists(pathAccounts) || !e.exists(pathPolicy) {
		return nil
	}
	args := []string{"check-config", e.P(pathAccounts), e.P(pathPolicy)}
	if e.exists(pathConns) {
		args = append(args, e.P(pathConns))
	}
	if e.CheckConfigFn != nil {
		return e.CheckConfigFn(e.P(pathExec), args)
	}
	if !e.real() {
		return nil
	}
	out, err := e.Run(pathExec, args...)
	if err != nil {
		return fmt.Errorf("the restored executable rejects the restored configuration (not started): %v %s", err, out)
	}
	return nil
}

// ---------- migración EXPLÍCITA de política v1 → v2 ----------

// policyMigrateV2 convierte policy.json de v1 a v2 SIN conceder nada: cambia «version» a 2 y añade «connection_grants» vacío.
// Nunca se invoca por efecto colateral. Exige un ejecutable instalado que entienda v2 (si no, el servicio dejaría de arrancar).
func (e *Env) policyMigrateV2(apply bool) error {
	if err := e.requireAdmin(); err != nil {
		return err
	}
	if !e.installed() {
		return errors.New("Secure Executor is not installed")
	}
	ok, err := fileSupportsV2(e.P(pathExec))
	if err != nil {
		return fmt.Errorf("cannot check the installed executable: %w", err)
	}
	if !ok {
		return errors.New("the installed executable does not understand policy v2 (it is v0.2): run «upgrade» with the v0.3 binaries first; nothing was changed")
	}
	return e.mutateConfig("policy-migrate-v2", apply, func() error {
		pol, err := e.loadPolicy()
		if err != nil {
			return err
		}
		switch pol.Version {
		case 2:
			return errors.New("the policy is already v2: nothing to migrate")
		case 1:
		default:
			return fmt.Errorf("policy version %d not supported", pol.Version)
		}
		before := len(pol.Grants)
		pol.Version = 2
		if pol.ConnectionGrants == nil {
			pol.ConnectionGrants = &[]polConnGrant{}
		}
		cat, err := e.loadCatalog()
		if err != nil {
			return err
		}
		pb, err := policyBytes(pol, cat)
		if err != nil {
			return err
		}
		if len(pol.Grants) != before || len(*pol.ConnectionGrants) != 0 {
			return errors.New("the migration must not grant operations (internal error)")
		}
		e.step("policy v1 → v2 (no new operations: connection_grants empty; %d Brevo account grants untouched)", before)
		return e.writeAtomic(pathPolicy, pb, 0600)
	})
}
