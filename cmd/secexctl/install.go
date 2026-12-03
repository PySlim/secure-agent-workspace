package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"example.com/secure-executor/internal/config"
)

type deployOpts struct {
	Src        string
	Identities bool // crear/verificar identidades
	NoActivate bool
	cfgOpts
}

var binSources = []struct{ Name, Dest string }{
	{"secure-executor", pathExec}, {"secure-exec", pathCLI}, {"secure-exec-admin", pathAdmin},
}

// preflight comprueba plataforma, dependencias y binarios SIN cambiar nada.
func (e *Env) preflight(src string, needBins bool) (Platform, error) {
	plat, err := e.detectPlatform()
	if err != nil {
		return plat, err
	}
	e.step("platform: %s — %s", plat, plat.Note)
	if !plat.Supported && !e.AllowPlat {
		return plat, fmt.Errorf("unsupported platform: %s (use --allow-unsupported-platform at your own risk)", plat.Note)
	}
	if e.real() || (!e.NoSystemd && !e.DryRun) {
		if v, err := e.systemdVersion(); err != nil {
			return plat, err
		} else if v < minSystemd {
			return plat, fmt.Errorf("systemd %d is too old (≥ %d is required for LoadCredential and %%d)", v, minSystemd)
		} else {
			e.step("systemd %d (≥ %d): ok", v, minSystemd)
		}
	}
	if e.real() {
		for _, t := range []string{"groupadd", "useradd", "usermod", "chgrp", "chmod", "systemctl"} {
			if _, err := exec.LookPath(t); err != nil {
				return plat, fmt.Errorf("missing dependency: %s", t)
			}
		}
		if os.Geteuid() != 0 && !e.DryRun {
			return plat, errors.New("root is required (sudo)")
		}
	}
	if needBins {
		if src == "" {
			return plat, errors.New("missing --src DIR with the compiled binaries (secure-executor, secure-exec, secure-exec-admin)")
		}
		for _, b := range binSources {
			p := filepath.Join(src, b.Name)
			if err := checkBinary(p, plat.Arch); err != nil {
				return plat, err
			}
		}
		e.step("binaries in %s verified (ELF %s)", src, plat.Arch)
	}
	return plat, nil
}

func (e *Env) installed() bool { return e.exists(pathExec) || e.exists(pathUnit) }

// migrateConfig crea catálogo y política cuando faltan (migración desde v0.1 incluida) y
// NUNCA modifica archivos existentes ni credenciales. Devuelve el catálogo en uso (puede ser nil).
func (e *Env) migrateConfig(o cfgOpts) (*catalog, error) {
	cat, err := e.loadCatalog()
	switch {
	case err == nil:
	case isNotExist(err) && e.exists(pathV01Key):
		e.step("migration from v0.1: the single credential (%s) moves to the account «principal» (only referenced; never copied or read)", pathV01Key)
		cat = &catalog{Version: 1, Accounts: []catAccount{{ID: "acct-0001", Alias: "principal", Name: "Cuenta principal (migrada de v0.1)", Enabled: true, Credential: "brevo_api_key"}},
			Legacy: &config.Legacy{Alias: "principal", Writes: false}}
		b, err := catalogBytes(cat)
		if err != nil {
			return nil, err
		}
		if err = e.writeAtomic(pathAccounts, b, 0600); err != nil {
			return nil, err
		}
	case isNotExist(err):
		return nil, nil // sin cuentas todavía: instalación inactiva
	case e.DryRun && errors.Is(err, fs.ErrPermission):
		e.logf("DRY: no permission to read %s (root is required); the migration will be evaluated on the real run", pathAccounts)
		return nil, nil
	default:
		return nil, err
	}
	if e.exists(pathPolicy) {
		return cat, nil
	}
	if e.DryRun {
		if err := e.validateIdentityChoices(o); err != nil { // mismas precondiciones que la ejecución efectiva (F-B1-3)
			return nil, err
		}
		apps := o.Approvers
		if len(apps) == 0 {
			apps = []string{"root"}
		}
		e.logf("DRY: would generate %s (agent %s, approvers %v)", pathPolicy, e.Names.Worker, apps)
		for _, a := range apps { // lo que cambiaría en los grupos de los aprobadores humanos
			if u, ok := e.user(a); ok && u.UID != 0 && !contains(e.groupsOf(a), e.Names.AdminGrp) {
				e.logf("DRY: usermod -aG %s %s   (the approver needs the administrative group)", e.Names.AdminGrp, a)
			}
		}
		return cat, nil
	}
	p := &policy{Version: 1}
	if err := e.applyIdentities(p, o); err != nil {
		return nil, err
	}
	ops := o.AgentOps
	if len(ops) == 0 {
		ops = defaultAgentOps
	}
	for _, a := range cat.Accounts {
		p.grant(e.Names.Worker, a.Alias, ops)
		for _, ap := range approverNames(p) {
			p.grant(ap, a.Alias, []string{"operations.approve"})
		}
	}
	b, err := policyBytes(p, cat)
	if err != nil {
		return nil, err
	}
	e.step("policy created: agent %s, approvers %v (deny by default)", e.Names.Worker, approverNames(p))
	return cat, e.writeAtomic(pathPolicy, b, 0600)
}

// writeUnits escribe la unidad y el drop-in gestionado; retira el drop-in de v0.1 (respaldado).
func (e *Env) writeUnits(cat *catalog) error {
	extra, _ := e.legacyDropin(pathDropinDir + "/" + managedDropin)
	ents, _ := os.ReadDir(e.P(pathDropinDir))
	var retire []string
	for _, x := range ents {
		if x.IsDir() || x.Name() == managedDropin || !strings.HasSuffix(x.Name(), ".conf") {
			continue
		}
		lines, err := e.legacyDropin(pathDropinDir + "/" + x.Name())
		if err != nil {
			return err
		}
		extra = append(extra, lines...)
		retire = append(retire, pathDropinDir+"/"+x.Name())
	}
	if err := e.writeAtomic(pathUnit, []byte(unitText(e.Names)), 0644); err != nil {
		return err
	}
	if cat != nil {
		if err := e.writeAtomic(pathDropinDir+"/"+managedDropin, []byte(dropinText(e.credentialLines(cat, extra))), 0644); err != nil {
			return err
		}
	}
	for _, r := range retire {
		e.step("removing the previous drop-in %s (its content is in the backup and in %s)", r, managedDropin)
		if err := e.remove(r); err != nil {
			return err
		}
	}
	return nil
}

// credentialsUnchanged comprueba que ningún archivo de credencial cambió respecto al respaldo.
func (e *Env) credentialsUnchanged(b *backup) error {
	for _, it := range b.M.Items {
		if !it.Exists || !(strings.HasPrefix(it.Path, credDir+"/") || strings.HasPrefix(it.Path, walletsDir+"/") || it.Path == pathV01Key) {
			continue
		}
		got, err := sha256File(e.P(it.Path))
		if err != nil || got != it.SHA256 {
			return fmt.Errorf("credential %s changed during the operation: aborting", it.Path)
		}
	}
	return nil
}

// health espera a que el socket del agente responda /health.
func (e *Env) health() error {
	if e.DryRun {
		return nil
	}
	if e.HealthFn != nil {
		return e.HealthFn()
	}
	if e.NoSystemd {
		e.logf("  (no systemd: the health check is skipped)")
		return nil
	}
	sock := e.P(agentSocket)
	cl := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}}
	deadline := time.Now().Add(e.HealthTO)
	var last error
	for time.Now().Before(deadline) {
		resp, err := cl.Get("http://unix/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return nil
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		last = err
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("the service did not answer /health: %v", last)
}

// apply recarga systemd, (re)inicia y comprueba la salud.
func (e *Env) activate(restart bool) error {
	if _, err := e.systemctl("daemon-reload"); err != nil {
		return err
	}
	if err := e.fp("after-reload"); err != nil {
		return err
	}
	if _, err := e.systemctl("enable", "secure-executor.service"); err != nil {
		return err
	}
	// tras varios fallos seguidos systemd limita los reinicios («Start request repeated too quickly»):
	// se reinicia el contador antes de arrancar (si no, la recuperación fallaría)
	_, _ = e.systemctl("reset-failed", "secure-executor.service")
	verb := "start"
	if restart {
		verb = "restart"
	}
	if out, err := e.systemctl(verb, "secure-executor.service"); err != nil {
		return fmt.Errorf("systemctl %s: %v %s", verb, err, out)
	}
	if err := e.fp("health"); err != nil {
		return err
	}
	return e.health()
}

// failSafe: ante un error restaura el respaldo; informa con claridad el resultado.
func (e *Env) failSafe(b *backup, cause error) error {
	if b == nil || e.DryRun {
		return cause
	}
	if e.unchangedSince(b) { // la operación falló antes de cambiar nada: no hay nada que restaurar y NO se reinicia el servicio
		e.logf("✗ %v", cause)
		e.logf("• nothing to restore: the service is not restarted")
		return cause
	}
	e.logf("✗ %v", cause)
	e.logf("↩ restoring the previous state from backup %s …", b.M.ID)
	// Si el estado anterior es v0.1 (sin autenticación), el acceso de los agentes se revoca y se
	// VERIFICA antes de poder arrancarlo; si no puede asegurarse, se restaura pero NO se inicia.
	safeStart, why := true, ""
	legacy := legacyTarget(b)
	if legacy {
		safeStart, why = e.prepareLegacyRecovery(b)
		if !safeStart {
			e.logf("! v0.1 will NOT be started: %s", why)
		}
	}
	if err := e.restore(b); err != nil {
		return fmt.Errorf("%v; RESTORE FAILED (%v). The complete backup is in %s: use «rollback --backup %s»", cause, err, b.Dir, b.M.ID)
	}
	_, _ = e.systemctl("daemon-reload")
	switch {
	case legacy && !safeStart:
		_, _ = e.systemctl("stop", "secure-executor.service")
		return fmt.Errorf("%v — the previous state was restored (backup %s) but the v0.1 service was NOT started: %s. Fix the agent's access («agent-access status») and start it by hand", cause, b.M.ID, why)
	case b.M.WasActive:
		_, _ = e.systemctl("reset-failed", "secure-executor.service")
		if _, err := e.systemctl("restart", "secure-executor.service"); err != nil {
			return fmt.Errorf("%v; state restored but the previous service did not restart: %v", cause, err)
		}
	case !b.M.WasEnabled:
		_, _ = e.systemctl("stop", "secure-executor.service")
		_, _ = e.systemctl("disable", "secure-executor.service")
	}
	return fmt.Errorf("%v — the previous state was restored (backup %s)", cause, b.M.ID)
}

// deploy implementa install y upgrade.
func (e *Env) deploy(op string, o deployOpts) (err error) {
	o.cfgOpts.NoIdentities = !o.Identities
	plat, err := e.preflight(o.Src, true)
	if err != nil {
		return err
	}
	if err = e.backupDirSafe(o.Src); err != nil { // antes de crear identidades o tocar nada
		return err
	}
	switch {
	case op == "install" && e.installed():
		return errors.New("Secure Executor is already installed: use «upgrade» (or «rollback»); install never overwrites an existing installation")
	case op == "upgrade" && !e.installed():
		return errors.New("there is no installation to upgrade: use «install»")
	}
	if o.Identities {
		if err := e.ensureIdentities(); err != nil {
			return err
		}
	}
	b, err := e.createBackup(op, o.Src, plat.String())
	if err != nil {
		return fmt.Errorf("could not create the backup first (nothing was changed): %w", err)
	}
	defer func() {
		if err != nil {
			err = e.failSafe(b, err)
		}
	}()
	if err = e.fp("after-backup"); err != nil {
		return err
	}
	for _, d := range []struct {
		p string
		m os.FileMode
	}{{filepath.Dir(pathExec), 0755}, {filepath.Dir(pathCtl), 0755}, {cfgDir, 0700}, {credDir, 0700}, {pathDropinDir, 0755}} {
		if err = e.mkdir(d.p, d.m); err != nil {
			return err
		}
	}
	for _, s := range binSources {
		var data []byte
		if data, err = os.ReadFile(filepath.Join(o.Src, s.Name)); err != nil {
			return err
		}
		e.step("install %s", s.Dest)
		if err = e.writeAtomic(s.Dest, data, 0755); err != nil {
			return err
		}
	}
	if data, rerr := os.ReadFile(filepath.Join(o.Src, "secure-executor-ctl")); rerr == nil {
		if err = e.writeAtomic(pathCtl, data, 0755); err != nil {
			return err
		}
	}
	if err = e.fp("after-binaries"); err != nil {
		return err
	}
	cat, err := e.migrateConfig(o.cfgOpts)
	if err != nil {
		return err
	}
	if err = e.fp("after-config"); err != nil {
		return err
	}
	if err = e.writeUnits(cat); err != nil {
		return err
	}
	if err = e.fp("after-unit"); err != nil {
		return err
	}
	if cat == nil && e.DryRun {
		e.logf("DRY: end of the dry run (nothing was changed; the configuration is not readable without root: its validation was NOT checked; run the dry run as root to match the preconditions of the real run)")
		return nil
	}
	if cat == nil {
		e.logf("✓ installed, INACTIVE: there are no accounts yet. Next: secure-executor-ctl account add --alias … --key-file … --apply")
		return nil
	}
	if e.DryRun { // la validación de la configuración vigente es la misma que hará la ejecución real (F-B1-3)
		if _, _, verr := e.validateConfig(); verr != nil && !errors.Is(verr, fs.ErrPermission) && !isNotExist(verr) { // sin permiso o sin archivo todavía (lo creará la ejecución real): no es verificable aquí
			return fmt.Errorf("validation before activation: %w", verr)
		}
		e.logf("DRY: preconditions checked with the same rules as the real run (nothing was changed)")
		return nil
	}
	if !e.DryRun {
		if _, _, err = e.validateConfig(); err != nil {
			return fmt.Errorf("validation before activation: %w", err)
		}
		if err = e.credentialsUnchanged(b); err != nil {
			return err
		}
		e.step("configuration validated (catalog, policy, credentials present with mode 0600)")
	}
	if o.NoActivate {
		e.logf("✓ %s completed WITHOUT activating (--no-activate). Backup %s", op, b.M.ID)
		return nil
	}
	if err = e.activate(op == "upgrade" && b.M.WasActive); err != nil {
		return err
	}
	e.logf("✓ %s completed and the service is healthy. Backup taken before: %s", op, b.M.ID)
	return nil
}

// rollbackTo restaura un respaldo (el más reciente si id == ""). Si el destino es v0.1 aplica los
// controles de agents.go: comprobar → revocar → verificar → recién entonces restaurar.
func (e *Env) rollbackTo(id string, revoke bool) (err error) {
	ids := e.listBackups()
	if len(ids) == 0 {
		return errors.New("there are no backups")
	}
	if id == "" || id == "latest" {
		// por defecto, el más reciente que NO sea un «pre-rollback» (así, tras un rollback fallido,
		// repetir el comando continúa hacia el mismo destino en vez de «deshacer» el intento)
		id = ids[len(ids)-1]
		for i := len(ids) - 1; i >= 0; i-- {
			if !strings.HasSuffix(ids[i], "-pre-rollback") {
				id = ids[i]
				break
			}
		}
	}
	if !contains(ids, id) {
		return fmt.Errorf("backup %q does not exist (available: %s)", id, strings.Join(ids, ", "))
	}
	b, err := loadBackup(filepath.Join(e.P(e.BackupDir), id))
	if err != nil {
		return err
	}
	if err = b.verify(); err != nil {
		return fmt.Errorf("backup %s is damaged, nothing is restored: %w", id, err)
	}
	legacy := legacyTarget(b)
	en := &rollbackEntry{Backup: id, Legacy: legacy, Outcome: "error"}
	if gerr := e.guardDBRollback(); gerr != nil { // operaciones DB pendientes/en curso/indeterminadas/inciertas: no se toca nada
		en.Error = gerr.Error()
		e.logRollback(en)
		return gerr
	}
	if cerr := e.rollbackCompat(b); cerr != nil { // política/conexiones que el ejecutable restaurado no entendería
		en.Error = cerr.Error()
		e.logRollback(en)
		return cerr
	}
	dbBefore, _ := e.dbInventory()
	defer func() {
		if err == nil {
			en.Outcome = "ok"
		} else {
			en.Error = err.Error()
		}
		e.logRollback(en)
	}()
	var rv *revocation
	if legacy {
		if rv, err = e.guardLegacyRollback(b, revoke, en); err != nil {
			return err
		}
	} else if revoke {
		e.logf("(the target is not v0.1: --revoke-agents does not apply)")
	}
	// si algo falla a partir de aquí: se restaura el estado previo (v0.2) y se devuelve el acceso revocado
	abort := func(pre *backup, cause error) error {
		out := e.failSafe(pre, cause)
		if pre != nil && !legacyTarget(pre) {
			e.regrant(rv)
		}
		return out
	}
	pre, perr := e.createBackup("pre-rollback", "", "")
	if perr != nil {
		e.regrant(rv)
		return fmt.Errorf("could not back up the current state: %w", perr)
	}
	if err = e.fp("rb-after-revoke"); err != nil {
		return abort(pre, err)
	}
	e.step("restore backup %s (%s)", id, b.M.Op)
	if err = e.restore(b); err != nil {
		return abort(pre, err)
	}
	if err = e.fp("rb-after-restore"); err != nil {
		return abort(pre, err)
	}
	if err = e.verifyDBInventory(dbBefore); err != nil { // el instalador jamás altera operaciones de bases de datos
		return abort(pre, err)
	}
	if err = e.verifyRestoredConfig(); err != nil { // nunca se inicia el servicio antiguo si su propia validación rechaza lo restaurado
		return abort(pre, err)
	}
	if _, err = e.systemctl("daemon-reload"); err != nil {
		return abort(pre, err)
	}
	if legacy && !e.DryRun {
		// última comprobación ANTES de arrancar v0.1: ni membresías ni procesos de agentes
		group, gid, gerr := e.targetSocketGroup(b)
		if gerr == nil {
			if probs := e.verifyNoAgentAccess(group, gid, e.agentRefs()); len(probs) > 0 {
				return abort(pre, fmt.Errorf("agent access was detected before starting v0.1: %s", strings.Join(probs, "; ")))
			}
		}
	}
	if b.M.WasActive {
		_, _ = e.systemctl("reset-failed", "secure-executor.service")
		if _, err = e.systemctl("restart", "secure-executor.service"); err != nil {
			return abort(pre, err)
		}
		if err = e.fp("rb-health"); err != nil {
			return abort(pre, err)
		}
		if err = e.health(); err != nil {
			return abort(pre, err)
		}
	} else {
		_, _ = e.systemctl("stop", "secure-executor.service")
		if !b.M.WasEnabled {
			_, _ = e.systemctl("disable", "secure-executor.service")
		}
	}
	e.logf("✓ backup %s restored. State before the rollback saved in %s", id, pre.M.ID)
	if legacy {
		e.logf("• v0.1 restored WITHOUT agent access (%v). To go back to v0.2: «upgrade» (puts the agent back in the socket group)", en.Revoked)
	}
	return nil
}

type uninstallOpts struct {
	PurgeSecrets bool
	Confirm      string
}

const purgePhrase = "DELETE-SECRETS"

// uninstall retira binarios y unidades; CONSERVA configuración, credenciales, estado y respaldos
// salvo orden administrativa explícita (--purge-secrets --confirm-purge ELIMINAR-SECRETOS).
func (e *Env) uninstall(o uninstallOpts) error {
	if o.PurgeSecrets && o.Confirm != purgePhrase {
		return fmt.Errorf("--purge-secrets requires --confirm-purge %s (deletes credentials and configuration; backups are kept)", purgePhrase)
	}
	if !e.installed() {
		return errors.New("Secure Executor is not installed")
	}
	b, err := e.createBackup("uninstall", "", "")
	if err != nil {
		return fmt.Errorf("could not back up before uninstalling (nothing was changed): %w", err)
	}
	_, _ = e.systemctl("stop", "secure-executor.service")
	_, _ = e.systemctl("disable", "secure-executor.service")
	// secure-executor-ctl NO se retira: es la herramienta de mantenimiento (hace falta para «rollback» o reinstalar)
	for _, p := range []string{pathCLI, pathAdmin, pathExec, pathUnit, pathDropinDir + "/" + managedDropin} {
		if err := e.remove(p); err != nil {
			return e.failSafe(b, err)
		}
	}
	_ = e.remove(pathDropinDir) // solo si queda vacío (os.Remove)
	_, _ = e.systemctl("daemon-reload")
	if o.PurgeSecrets {
		e.step("PURGE confirmed: deleting %s and %s (the backups in %s are kept)", cfgDir, stateDir, e.BackupDir)
		if !e.DryRun {
			if err := os.RemoveAll(e.P(cfgDir)); err != nil {
				return err
			}
			if err := os.RemoveAll(e.P(stateDir)); err != nil {
				return err
			}
		}
	} else {
		e.logf("• KEPT: %s (configuration and credentials), %s (state/audit), backups in %s, the system identities and the tool %s", cfgDir, stateDir, e.BackupDir, pathCtl)
	}
	e.logf("✓ uninstalled. Backup taken before: %s", b.M.ID)
	return nil
}
