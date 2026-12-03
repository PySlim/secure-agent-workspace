package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// workerCheck: comprobaciones de SOLO LECTURA del aislamiento de la identidad de Claude Code.
// No lee el contenido de ningún archivo de credenciales; solo existencia, propietario y modo.
func (e *Env) workerCheck() *report {
	r := &report{}
	n := e.Names
	u, ok := e.user(n.Worker)
	if !ok {
		r.warn("W00", "identity "+n.Worker, "does not exist yet (created by install/upgrade)")
		return r
	}
	r.cond(u.UID >= 1000 && u.UID != 0, "W01", n.Worker+" with a regular user UID, not root", fmt.Sprintf("uid %d", u.UID), "FAIL")
	gs := e.groupsOf(n.Worker)
	var extra []string
	for _, g := range gs {
		if g != n.Worker && g != n.AgentGrp {
			extra = append(extra, g)
		}
	}
	r.cond(len(extra) == 0, "W02", "only its own groups and "+n.AgentGrp, fmt.Sprintf("additional groups %v", extra), "FAIL")
	r.cond(len(e.privilegedMembership(n.Worker)) == 0, "W03", "no wheel/sudo/docker or administrative groups", fmt.Sprintf("%v", e.privilegedMembership(n.Worker)), "FAIL")
	if e.real() && os.Geteuid() == 0 {
		out, _ := e.Run("sudo", "-n", "-l", "-U", n.Worker)
		low := strings.ToLower(out)
		r.cond(strings.Contains(low, "not allowed") || strings.Contains(low, "no puede ejecutar") || strings.Contains(low, "no está permitido"), "W04", "sudo: no permissions for "+n.Worker, clean(out, 160), "FAIL")
	} else {
		r.add("W04", "worker sudo", "WARN", "cannot be checked without root (use sudo secure-executor-ctl worker check)")
	}
	home := u.Home
	if home == "" || !strings.HasPrefix(home, "/home/") {
		r.fail("W05", "home under /home", "home "+home)
		return r
	}
	fi, err := os.Lstat(e.P(home))
	if err != nil || !fi.IsDir() {
		r.fail("W05", "home exists", "does not exist: "+home)
		return r
	}
	if uid, ok := fileUID(fi); ok && !e.NoChown {
		r.cond(int(uid) == u.UID, "W05", "home owned by "+n.Worker, fmt.Sprintf("owner uid %d", uid), "FAIL")
	}
	r.cond(fi.Mode().Perm()&0077 == 0, "W06", "private home (0700): not shared with the operator or others", fmt.Sprintf("mode %o", fi.Mode().Perm()), "FAIL")
	// nadie más en el grupo propio del worker (daría acceso a su home)
	for _, g := range mustGroups(e) {
		if g.Name == n.Worker && len(g.Members) > 0 {
			r.fail("W07", "own group of "+n.Worker+" without other members", fmt.Sprintf("members %v", g.Members))
		}
	}
	// credenciales personales heredadas
	var found []string
	for _, p := range []string{".ssh", ".aws", ".gnupg", ".kube", ".docker/config.json", ".netrc", ".git-credentials", ".config/gh", ".config/gcloud", ".azure", ".npmrc", ".pypirc", ".config/rclone"} {
		if _, err := os.Lstat(filepath.Join(e.P(home), p)); err == nil {
			found = append(found, p)
		}
	}
	r.cond(len(found) == 0, "W08", "no credentials of other accounts (SSH, AWS, GitHub, cloud, …)", fmt.Sprintf("%v exist: they must not be inherited from the operator", found), "FAIL")
	// el inicio de sesión de Claude es PROPIO: archivo del worker, 0600
	cred := filepath.Join(e.P(home), ".claude/.credentials.json")
	if cfi, err := os.Lstat(cred); err == nil {
		okc := cfi.Mode().IsRegular() && cfi.Mode().Perm()&0177 == 0
		if uid, ok := fileUID(cfi); ok && !e.NoChown && int(uid) != u.UID {
			okc = false
		}
		r.cond(okc, "W09", "own Claude Code credentials (0600, owned by the worker)", "wrong mode/owner (copied from the operator?)", "FAIL")
	} else {
		r.add("W09", "Claude Code login", "WARN", "no own session yet (use «claude auth login» inside the worker's session)")
	}
	// nada compartido: entradas de otro propietario, escribibles por otros o enlaces a otros homes
	var shared []string
	_ = filepath.WalkDir(e.P(home), func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == e.P(home) {
			return nil
		}
		rel, _ := filepath.Rel(e.P(home), p)
		if strings.Count(rel, string(filepath.Separator)) > 3 {
			return filepath.SkipDir
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if uid, ok := fileUID(info); ok && !e.NoChown && int(uid) != u.UID {
			shared = append(shared, rel+" (other owner)")
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			if t, err := os.Readlink(p); err == nil && strings.HasPrefix(t, "/home/") && !strings.HasPrefix(t, home) {
				shared = append(shared, rel+" (link to "+t+")")
			}
		} else if info.Mode().Perm()&0002 != 0 {
			shared = append(shared, rel+" (world-writable)")
		}
		return nil
	})
	r.cond(len(shared) == 0, "W10", "no entries shared with other users", strings.Join(shared, "; "), "FAIL")
	// proyectos autorizados
	if pi, err := os.Lstat(filepath.Join(e.P(home), "projects")); err == nil {
		r.cond(pi.IsDir() && pi.Mode().Perm()&0027 == 0, "W11", "projects directory without «other» access or group write", fmt.Sprintf("mode %o", pi.Mode().Perm()), "FAIL")
	} else {
		r.add("W11", "projects directory", "WARN", "does not exist: "+home+"/projects")
	}
	// Skill v0.2 presente y no modificable por otros
	if sfi, err := os.Lstat(filepath.Join(e.P(home), ".claude/skills/brevo/SKILL.md")); err == nil {
		r.cond(sfi.Mode().Perm()&0022 == 0, "W12", "worker's brevo skill not writable by others", fmt.Sprintf("mode %o", sfi.Mode().Perm()), "FAIL")
	} else {
		r.add("W12", "brevo skill v0.2 in the worker", "WARN", "not installed yet (install/worker-setup.sh)")
	}
	// binario de Claude Code accesible para el worker
	have := false
	for _, p := range []string{home + "/.local/bin/claude", "/usr/local/bin/claude-code"} {
		if _, err := os.Lstat(e.P(p)); err == nil {
			have = true
		}
	}
	if have {
		r.ok("W13", "Claude Code installed for the worker")
	} else {
		r.add("W13", "Claude Code installed for the worker", "WARN", "not found in ~/.local/bin or /usr/local/bin/claude-code")
	}
	return r
}

func mustGroups(e *Env) []groupEnt { g, _ := e.groups(); return g }
