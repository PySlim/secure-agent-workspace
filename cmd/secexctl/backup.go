package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type bItem struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	Mode   uint32 `json:"mode,omitempty"`
	UID    int    `json:"uid,omitempty"`
	GID    int    `json:"gid,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Stored string `json:"stored,omitempty"`
}

type manifest struct {
	Version     int       `json:"version"`
	ID          string    `json:"id"`
	Op          string    `json:"op"`
	Time        string    `json:"time"`
	Tool        string    `json:"tool"`
	Platform    string    `json:"platform,omitempty"`
	WasActive   bool      `json:"was_active"`
	WasEnabled  bool      `json:"was_enabled"`
	Items       []bItem   `json:"items"`
	CreatedDirs []string  `json:"created_dirs,omitempty"`
	DirModes    []dirMode `json:"dir_modes,omitempty"` // modo de los directorios EXISTENTES que la operación puede endurecer
	// DBOps: inventario (nombre y hash) de operations-db/ en el momento del respaldo. NO se copia el contenido: el instalador
	// jamás modifica esas operaciones; el inventario sirve para comprobar que siguen idénticas tras una restauración.
	DBOps []dbItem `json:"db_ops,omitempty"`
}

type dirMode struct {
	Path string `json:"path"`
	Mode uint32 `json:"mode"`
}

type backup struct {
	Dir string // ruta absoluta (real)
	M   manifest
}

var trackedDirs = []string{pathDropinDir, credDir, cfgDir}

// trackedPaths: todo lo que una operación puede crear o modificar.
func (e *Env) trackedPaths() []string {
	set := map[string]bool{}
	for _, p := range []string{pathCLI, pathAdmin, pathExec, pathCtl, pathUnit, pathDropinDir + "/" + managedDropin, pathAccounts, pathPolicy, pathConns, pathV01Key, pathDirectAgents} {
		set[p] = true
	}
	for _, d := range append([]string{pathDropinDir, credDir}, e.walletDirs()...) {
		ents, err := os.ReadDir(e.P(d))
		if err != nil {
			continue
		}
		for _, x := range ents {
			set[d+"/"+x.Name()] = true
		}
	}
	return sortedKeys(set)
}

// walletDirs lista los directorios wallets/<ref> existentes.
func (e *Env) walletDirs() []string {
	ents, err := os.ReadDir(e.P(walletsDir))
	if err != nil {
		return nil
	}
	var out []string
	for _, x := range ents {
		if x.IsDir() {
			out = append(out, walletsDir+"/"+x.Name())
		}
	}
	return out
}

// backupDirSafe rechaza directorios de respaldo dentro de un módulo Go o del árbol fuente.
func (e *Env) backupDirSafe(src string) error {
	abs := e.P(e.BackupDir)
	if !filepath.IsAbs(abs) {
		return errors.New("the backup directory must be absolute")
	}
	for d := abs; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return fmt.Errorf("the backup directory %s is inside a Go module (%s): choose another one", abs, d)
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	if src != "" {
		if s, err := filepath.Abs(src); err == nil && (abs == s || strings.HasPrefix(abs+"/", s+"/")) {
			return fmt.Errorf("the backup directory is inside the source directory %s", s)
		}
	}
	return nil
}

func escapePath(p string) string { return strings.ReplaceAll(strings.TrimPrefix(p, "/"), "/", "__") }

// createBackup copia (modo 0600, directorio 0700) todo lo rastreado y verifica cada copia.
func (e *Env) createBackup(op, src, platform string) (*backup, error) {
	if err := e.backupDirSafe(src); err != nil {
		return nil, err
	}
	now := e.Now().UTC()
	id := now.Format("20060102T150405Z") + "-" + op
	dir := filepath.Join(e.P(e.BackupDir), id)
	if e.DryRun {
		e.logf("DRY: backup in %s", filepath.Join(e.BackupDir, id))
		return &backup{Dir: dir, M: manifest{ID: id, Op: op}}, nil
	}
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0700); err != nil {
		return nil, err
	}
	for _, d := range []string{e.P(e.BackupDir), dir, filepath.Join(dir, "files")} {
		if err := os.Chmod(d, 0700); err != nil {
			return nil, err
		}
	}
	m := manifest{Version: 1, ID: id, Op: op, Time: now.Format("2006-01-02T15:04:05Z"), Tool: toolVersion, Platform: platform}
	if !e.NoSystemd {
		if out, _ := e.Run("systemctl", "is-active", "secure-executor"); strings.TrimSpace(out) == "active" {
			m.WasActive = true
		}
		if out, _ := e.Run("systemctl", "is-enabled", "secure-executor"); strings.TrimSpace(out) == "enabled" {
			m.WasEnabled = true
		}
	}
	seenDir := map[string]bool{}
	for _, tp := range append(e.trackedPaths(), credDir+"/.", walletsDir+"/.", pathDropinDir+"/.", stateDir+"/.") {
		var chain []string
		for d := filepath.Dir(tp); d != "/" && d != "."; d = filepath.Dir(d) {
			chain = append([]string{d}, chain...)
		}
		for _, d := range chain { // de la raíz hacia abajo
			if seenDir[d] {
				continue
			}
			seenDir[d] = true
			if fi, err := os.Lstat(e.P(d)); err != nil {
				m.CreatedDirs = append(m.CreatedDirs, d)
			} else if contains(append([]string{cfgDir, credDir, walletsDir, pathDropinDir, filepath.Dir(pathCtl), filepath.Dir(pathExec), filepath.Dir(pathCLI)}, e.walletDirs()...), d) {
				m.DirModes = append(m.DirModes, dirMode{d, uint32(fi.Mode().Perm())})
			}
		}
	}
	for _, sp := range e.trackedPaths() {
		fi, err := os.Lstat(e.P(sp))
		if err != nil {
			if isNotExist(err) {
				m.Items = append(m.Items, bItem{Path: sp})
				continue
			}
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file (link or another type): it cannot be backed up safely", sp)
		}
		sum, err := sha256File(e.P(sp))
		if err != nil {
			return nil, err
		}
		stored := "files/" + escapePath(sp)
		data, err := os.ReadFile(e.P(sp))
		if err != nil {
			return nil, err
		}
		if err = os.WriteFile(filepath.Join(dir, stored), data, 0600); err != nil {
			return nil, err
		}
		if got, err := sha256File(filepath.Join(dir, stored)); err != nil || got != sum {
			return nil, fmt.Errorf("the copy of %s does not match the original", sp)
		}
		it := bItem{Path: sp, Exists: true, Mode: uint32(fi.Mode().Perm()), SHA256: sum, Stored: stored}
		if u, ok := fileUID(fi); ok {
			it.UID = int(u)
		}
		if g, ok := fileGID(fi); ok {
			it.GID = int(g)
		}
		m.Items = append(m.Items, it)
	}
	if inv, ierr := e.dbInventory(); ierr == nil {
		m.DBOps = inv
	} else if !isNotExist(ierr) {
		e.logf("  warning: could not inventory operations-db/ (%v); a safe rollback will require it", ierr)
	}
	mb, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), append(mb, '\n'), 0600); err != nil {
		return nil, err
	}
	e.step("backup %s (%d items, mode 0600)", id, len(m.Items))
	return &backup{Dir: dir, M: m}, nil
}

func loadBackup(dir string) (*backup, error) {
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("unreadable backup: %w", err)
	}
	var m manifest
	if err = json.Unmarshal(b, &m); err != nil || m.Version != 1 {
		return nil, errors.New("invalid backup manifest")
	}
	return &backup{Dir: dir, M: m}, nil
}

func (e *Env) listBackups() []string {
	ents, err := os.ReadDir(e.P(e.BackupDir))
	if err != nil {
		return nil
	}
	var ids []string
	for _, x := range ents {
		if x.IsDir() {
			if _, err := os.Stat(filepath.Join(e.P(e.BackupDir), x.Name(), "manifest.json")); err == nil {
				ids = append(ids, x.Name())
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// verify comprueba la integridad de todas las copias ANTES de tocar nada.
func (b *backup) verify() error {
	for _, it := range b.M.Items {
		if !it.Exists {
			continue
		}
		got, err := sha256File(filepath.Join(b.Dir, it.Stored))
		if err != nil {
			return fmt.Errorf("the copy of %s is missing: %w", it.Path, err)
		}
		if got != it.SHA256 {
			return fmt.Errorf("the copy of %s is damaged (hash differs)", it.Path)
		}
	}
	return nil
}

// restore devuelve el sistema al estado del respaldo. Nada se borra de forma irrecuperable:
// lo que la operación creó y no existía antes se retira (los archivos de credenciales y de
// configuración se MUEVEN a rolled-back-extras dentro del respaldo).
func (e *Env) restore(b *backup) error {
	if err := b.verify(); err != nil {
		return fmt.Errorf("backup cannot be verified, nothing is restored: %w", err)
	}
	have := map[string]bool{}
	for _, it := range b.M.Items {
		have[it.Path] = true
	}
	extras := filepath.Join(b.Dir, "rolled-back-extras")
	moveExtra := func(sp string) error {
		if e.DryRun {
			e.logf("DRY: set aside %s", sp)
			return nil
		}
		if err := os.MkdirAll(extras, 0700); err != nil {
			return err
		}
		dst := filepath.Join(extras, escapePath(sp))
		data, err := os.ReadFile(e.P(sp))
		if err != nil {
			return err
		}
		if err = os.WriteFile(dst, data, 0600); err != nil {
			return err
		}
		return os.Remove(e.P(sp))
	}
	e.cleanStaleTmp()
	var errs []string
	for _, it := range b.M.Items {
		if it.Exists {
			data, err := os.ReadFile(filepath.Join(b.Dir, it.Stored))
			if err == nil {
				err = e.writeAtomic(it.Path, data, fs.FileMode(it.Mode))
			}
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", it.Path, err))
			}
			continue
		}
		if e.exists(it.Path) {
			var err error
			if strings.HasPrefix(it.Path, cfgDir+"/") { // configuración y credenciales: se apartan, no se destruyen
				err = moveExtra(it.Path)
			} else { // binarios y unidades generados por la operación
				err = e.remove(it.Path)
			}
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", it.Path, err))
			}
		}
	}
	// archivos nuevos en directorios rastreados que no estaban en el respaldo
	for _, d := range append([]string{pathDropinDir, credDir}, e.walletDirs()...) {
		ents, _ := os.ReadDir(e.P(d))
		for _, x := range ents {
			sp := d + "/" + x.Name()
			if !have[sp] && !x.IsDir() {
				if err := moveExtra(sp); err != nil {
					errs = append(errs, fmt.Sprintf("%s: %v", sp, err))
				}
			}
		}
	}
	if !e.DryRun {
		for _, dm := range b.M.DirModes {
			if !e.exists(dm.Path) { // directorio que existía (aunque vacío) y que una operación posterior retiró
				_ = os.MkdirAll(e.P(dm.Path), 0755)
			}
			if e.exists(dm.Path) {
				_ = os.Chmod(e.P(dm.Path), fs.FileMode(dm.Mode))
			}
		}
		for _, wd := range e.walletDirs() { // wallets creados por la operación: el directorio vacío se retira (solo si está vacío)
			_ = os.Remove(e.P(wd))
		}
		for i := len(b.M.CreatedDirs) - 1; i >= 0; i-- {
			_ = os.Remove(e.P(b.M.CreatedDirs[i])) // solo si está vacío
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// unchangedSince indica si el sistema rastreado es IDÉNTICO al del respaldo (mismo contenido y modo de cada archivo, sin archivos
// nuevos en los directorios rastreados). Sirve para no restaurar ni reiniciar el servicio cuando una operación se rechazó ANTES de
// cambiar nada (alias repetido, política ya migrada, conexión inexistente…): reiniciar entonces solo interrumpe al agente.
func (e *Env) unchangedSince(b *backup) bool {
	have := map[string]bool{}
	for _, it := range b.M.Items {
		have[it.Path] = true
		fi, err := os.Lstat(e.P(it.Path))
		if !it.Exists {
			if err == nil {
				return false
			}
			continue
		}
		if err != nil || !fi.Mode().IsRegular() || uint32(fi.Mode().Perm()) != it.Mode {
			return false
		}
		if sum, err := sha256File(e.P(it.Path)); err != nil || sum != it.SHA256 {
			return false
		}
	}
	for _, p := range e.trackedPaths() { // lo nuevo en los directorios rastreados (credenciales, wallets, drop-ins)
		if !have[p] {
			return false
		}
	}
	return true
}

// cleanStaleTmp elimina los temporales «.*.secexctl-tmp» que deja una ejecución interrumpida
// (kill -9 a mitad de una escritura atómica). Solo toca archivos con ese sufijo exacto.
func (e *Env) cleanStaleTmp() {
	if e.DryRun {
		return
	}
	dirs := map[string]bool{pathDropinDir: true, credDir: true, cfgDir: true, walletsDir: true, filepath.Dir(pathUnit): true}
	for _, p := range e.trackedPaths() {
		dirs[filepath.Dir(p)] = true
	}
	for d := range dirs {
		ents, err := os.ReadDir(e.P(d))
		if err != nil {
			continue
		}
		for _, x := range ents {
			if !x.IsDir() && strings.HasPrefix(x.Name(), ".") && strings.HasSuffix(x.Name(), ".secexctl-tmp") {
				_ = os.Remove(filepath.Join(e.P(d), x.Name()))
			}
		}
	}
}
