package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type check struct {
	ID, Desc, Status, Detail string // Status: OK | WARN | FAIL
}

type report struct{ Checks []check }

func (r *report) add(id, desc, status, detail string) {
	r.Checks = append(r.Checks, check{id, desc, status, detail})
}
func (r *report) ok(id, desc string)           { r.add(id, desc, "OK", "") }
func (r *report) warn(id, desc, detail string) { r.add(id, desc, "WARN", detail) }
func (r *report) fail(id, desc, detail string) { r.add(id, desc, "FAIL", detail) }
func (r *report) cond(c bool, id, desc, bad, sev string) {
	if c {
		r.ok(id, desc)
	} else {
		r.add(id, desc, sev, bad)
	}
}

func (r *report) count(s string) int {
	n := 0
	for _, c := range r.Checks {
		if c.Status == s {
			n++
		}
	}
	return n
}

func (e *Env) modeOf(sysPath string) (fs.FileInfo, error) { return os.Lstat(e.P(sysPath)) }

// doctor es de SOLO LECTURA: no modifica nada ni lee el contenido de las claves.
func (e *Env) doctor() *report {
	r := &report{}
	n := e.Names
	if e.real() && os.Geteuid() != 0 {
		r.warn("D00", "diagnostic permissions", "not running as root: /etc/secure-executor and the backups cannot be read (partial results); use sudo")
	}
	plat, err := e.detectPlatform()
	switch {
	case err != nil:
		r.fail("D01", "platform", err.Error())
	case !plat.Supported:
		r.fail("D01", "supported platform", plat.String()+": "+plat.Note)
	default:
		r.add("D01", "supported platform", "OK", plat.String())
	}

	// binarios
	for _, p := range []string{pathExec, pathCLI, pathAdmin} {
		fi, err := e.modeOf(p)
		switch {
		case err != nil:
			r.fail("D02", "binary "+p, "does not exist")
			continue
		case !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || fi.Mode().Perm()&0111 == 0:
			r.fail("D02", "binary "+p, fmt.Sprintf("mode %v (must be executable and not writable by group/others)", fi.Mode()))
			continue
		}
		if uid, ok := fileUID(fi); ok && !e.NoChown && uid != 0 {
			r.fail("D02", "binary "+p, "not owned by root")
			continue
		}
		if strings.Contains(p, "/home/") {
			r.fail("D02", "binary "+p, "personal path")
			continue
		}
		if plat.Arch != "" {
			if err := checkBinary(e.P(p), plat.Arch); err != nil {
				r.warn("D02", "binary "+p, err.Error())
				continue
			}
		}
		r.ok("D02", "binary "+p)
	}

	// unidad
	ub, uerr := e.read(pathUnit)
	if uerr != nil {
		r.fail("D03", "systemd unit", "does not exist: "+pathUnit)
	} else {
		u := string(ub)
		var missing []string
		for _, d := range requiredUnitDirectives {
			if !strings.Contains(u, "\n"+d+"\n") {
				missing = append(missing, d)
			}
		}
		r.cond(len(missing) == 0, "D03", "unit with the required hardening", "missing: "+strings.Join(missing, ", "), "FAIL")
		r.cond(strings.Contains(u, "\nUser="+n.Svc+"\n") && strings.Contains(u, "\nGroup="+n.AgentGrp+"\n") && strings.Contains(u, "\nSupplementaryGroups="+n.AdminGrp+"\n"),
			"D04", "unit with a restricted identity ("+n.Svc+":"+n.AgentGrp+", +"+n.AdminGrp+")", "User/Group/SupplementaryGroups do not match", "FAIL")
		r.cond(!strings.Contains(u, "/home/") && !strings.Contains(u, "=root\n"), "D05", "unit without personal paths or User=root", "contains /home or User=root", "FAIL")
		r.cond(!strings.Contains(u, "LoadCredential="), "D06", "credentials only in the managed drop-in", "the unit declares LoadCredential", "WARN")
	}

	// configuración
	cat, pol, cerr := e.validateConfig()
	if fi, err := e.modeOf(cfgDir); err != nil {
		r.fail("D07", "configuration directory", "does not exist: "+cfgDir)
	} else {
		r.cond(fi.Mode().Perm()&0077 == 0, "D07", "directory "+cfgDir+" without group/other access", fmt.Sprintf("mode %o", fi.Mode().Perm()), "FAIL")
	}
	if fi, err := e.modeOf(credDir); err == nil {
		r.cond(fi.Mode().Perm()&0077 == 0, "D08", "credentials directory 0700", fmt.Sprintf("mode %o", fi.Mode().Perm()), "FAIL")
	}
	if fi, err := e.modeOf(walletsDir); err == nil {
		r.cond(fi.Mode().Perm()&0077 == 0 && fi.IsDir(), "D31", "wallets directory 0700", fmt.Sprintf("mode %v", fi.Mode()), "FAIL")
	}
	for _, p := range []string{pathAccounts, pathPolicy, pathConns} {
		if fi, err := e.modeOf(p); err == nil {
			r.cond(fi.Mode().Perm()&0022 == 0 && fi.Mode().IsRegular(), "D09", p+" not writable by others", fmt.Sprintf("mode %v", fi.Mode()), "FAIL")
		}
	}
	if cerr != nil {
		r.fail("D10", "valid catalog, policy and credentials", cerr.Error())
	} else {
		r.add("D10", "valid catalog, policy and credentials", "OK", fmt.Sprintf("%d accounts, %d identities", len(cat.Accounts), len(pol.Identities)))
		// credenciales huérfanas (se conservan: solo aviso)
		inCat := map[string]bool{}
		for _, a := range cat.Accounts {
			inCat[a.Credential] = true
		}
		if conns, cerr := e.loadConns(); cerr == nil { // las referencias de las conexiones tampoco son huérfanas
			for _, c := range conns.Connections {
				users, pems, _, wpass := connRefs(c)
				for _, ref := range append(append(users, pems...), wpass) {
					inCat[ref] = true
				}
			}
		}
		ents, _ := os.ReadDir(e.P(credDir))
		for _, x := range ents {
			if !inCat[x.Name()] {
				r.warn("D11", "credential not referenced by the catalog", x.Name()+" (kept; nothing is deleted automatically)")
			}
		}
	}
	if db, err := e.read(pathDropinDir + "/" + managedDropin); err != nil {
		r.fail("D12", "managed credentials drop-in", "does not exist: "+managedDropin)
	} else if cat != nil {
		var miss []string
		for _, l := range e.credentialLines(cat, nil) {
			if !strings.Contains(string(db), "LoadCredential="+l.Name+":") {
				miss = append(miss, l.Name)
			}
		}
		r.cond(len(miss) == 0, "D12", "drop-in with LoadCredential for every account", "missing: "+strings.Join(miss, ", "), "FAIL")
	}
	if ents, err := os.ReadDir(e.P(pathDropinDir)); err == nil {
		for _, x := range ents {
			if x.Name() != managedDropin && strings.HasSuffix(x.Name(), ".conf") {
				if b, _ := e.read(pathDropinDir + "/" + x.Name()); strings.Contains(string(b), "LoadCredential=") {
					r.warn("D13", "another drop-in with LoadCredential", x.Name()+" may duplicate or contradict the managed one")
				}
			}
		}
	}

	// identidades y aislamiento
	if pol != nil {
		var agentUIDs, appUIDs = map[int]string{}, map[int]string{}
		for _, i := range pol.Identities {
			if i.Role == "agent" {
				agentUIDs[int(i.UID)] = i.Name
			} else {
				appUIDs[int(i.UID)] = i.Name
			}
		}
		for uid, name := range agentUIDs {
			u, ok := e.userByUID(uid)
			if !ok {
				r.fail("D14", "agent "+name+": existing user", fmt.Sprintf("uid %d does not exist", uid))
				continue
			}
			da, direct := e.isDirectAgent(u.Name, uid)
			bad := e.privilegedMembership(u.Name)
			if direct {
				bad = e.escalationGroups(u.Name)
			}
			switch {
			case len(bad) > 0 && direct:
				// SECEX-IDENTITY-001: riesgo aceptado de forma expresa; se informa SIEMPRE, nunca como OK.
				r.warn("D14", "agent "+u.Name+" in DIRECT MODE with privileged groups", fmt.Sprintf("%v: NO isolation from a compromised agent; human approval is NOT a strong security boundary in this mode (accepted risk, proposal %s)", bad, short(da.ProposalSHA256)))
			case len(bad) > 0:
				r.fail("D14", "agent "+u.Name+" without privileged groups", fmt.Sprintf("member of %v (R1: an agent with privileges defeats the separation)", bad))
			case direct:
				r.warn("D14", "agent "+u.Name+" in DIRECT MODE", "no privileged groups detected, but it shares a person's session and home: not equivalent to the isolated mode")
			default:
				r.ok("D14", "agent "+u.Name+" without wheel/sudo/docker or administrative groups")
			}
			if u.Name != n.Worker && !direct {
				r.warn("D15", "agent "+u.Name, "not the dedicated identity "+n.Worker+": is it a personal account? (R1)")
			}
			if direct && contains(e.groupsOf(u.Name), n.AdminGrp) {
				r.fail("D35", "direct agent "+u.Name+" outside the administrative group", "member of "+n.AdminGrp)
			}
			if _, both := appUIDs[uid]; both {
				r.fail("D16", "agent and approver with the same UID", fmt.Sprintf("uid %d", uid))
			}
		}
		for uid, name := range appUIDs {
			u, ok := e.userByUID(uid)
			if !ok {
				r.fail("D17", "approver "+name+": existing user", fmt.Sprintf("uid %d does not exist", uid))
				continue
			}
			if uid != 0 {
				r.cond(contains(e.groupsOf(u.Name), n.AdminGrp), "D32", "approver "+u.Name+" in group "+n.AdminGrp+" (can use the administrative channel)", "not a member: could not approve", "FAIL")
				if bad := e.privilegedMembership(u.Name, n.AdminGrp); len(bad) > 0 {
					r.warn("D33", "approver "+u.Name+" with privileged groups", fmt.Sprintf("%v: equivalent to root; keep its administrative session separate from the agent's", bad))
				}
				if contains(e.groupsOf(u.Name), n.AgentGrp) {
					r.warn("D34", "approver "+u.Name+" in the agent socket group ("+n.AgentGrp+")", "no longer needed since v0.2 (with v0.1 it would give direct writes): consider removing it")
				}
			}
		}
		if len(appUIDs) == 0 {
			r.fail("D17", "at least one approver", "the policy defines no approvers: writes would be disabled")
		}
		// registro de identidades en modo directo: coherente con la política y protegido
		if e.exists(pathDirectAgents) {
			if fi, err := e.modeOf(pathDirectAgents); err == nil {
				r.cond(fi.Mode().Perm()&0077 == 0, "D36", "direct mode record 0600", fmt.Sprintf("mode %o", fi.Mode().Perm()), "FAIL")
			}
			if reg, err := e.loadDirect(); err != nil {
				r.fail("D36", "readable direct mode record", err.Error())
			} else {
				for _, a := range reg.Agents {
					name, inPol := agentUIDs[int(a.UID)]
					switch {
					case inPol && name == a.Identity:
					case inPol:
						r.fail("D36", "direct record "+a.Identity, fmt.Sprintf("in the policy uid %d belongs to %q", a.UID, name))
					default:
						r.warn("D36", "direct record "+a.Identity, "not an agent in the policy (orphan, no access): remove it with «change propose revoke-direct»")
					}
				}
			}
		}
	}
	if w, ok := e.user(n.Worker); ok {
		gs := e.groupsOf(n.Worker)
		extra := []string{}
		for _, g := range gs {
			if g != n.Worker && g != n.AgentGrp {
				extra = append(extra, g)
			}
		}
		r.cond(len(extra) == 0, "D18", n.Worker+": only its own groups and "+n.AgentGrp, fmt.Sprintf("extra groups %v", extra), "FAIL")
		r.cond(!contains(gs, n.AdminGrp), "D19", n.Worker+" outside the administrative group", "member of "+n.AdminGrp, "FAIL")
		if fi, err := e.modeOf(w.Home); err == nil {
			r.cond(fi.Mode().Perm()&0077 == 0, "D20", "home of "+n.Worker+" private (0700)", fmt.Sprintf("mode %o", fi.Mode().Perm()), "WARN")
		}
	} else {
		r.warn("D18", "dedicated identity "+n.Worker, "does not exist yet")
	}
	if s, ok := e.user(n.Svc); ok {
		r.cond(len(e.privilegedMembership(s.Name, n.AdminGrp)) == 0, "D21", "service user without privileged groups", fmt.Sprintf("%v", e.privilegedMembership(s.Name, n.AdminGrp)), "FAIL")
		r.cond(strings.Contains(s.Shell, "nologin") || strings.HasSuffix(s.Shell, "/false"), "D22", "service user without a shell", "shell "+s.Shell, "WARN")
		r.cond(contains(e.groupsOf(n.Svc), n.AdminGrp), "D23", "the service is in the administrative group (to assign it to the socket)", "not a member of "+n.AdminGrp, "FAIL")
	} else {
		r.fail("D21", "service user "+n.Svc, "does not exist")
	}
	// homes de personas: legibles por otros → el agente podría leerlos
	if us, err := e.passwd(); err == nil {
		for _, u := range us {
			if u.UID >= 1000 && u.UID < 60000 && u.Name != n.Worker && !strings.Contains(u.Shell, "nologin") && u.Home != "" {
				if fi, err := e.modeOf(u.Home); err == nil && fi.Mode().Perm()&0007 != 0 {
					r.warn("D24", "home of "+u.Name, fmt.Sprintf("mode %o: readable by other identities (restrict it to 0700 to isolate the operator's personal credentials)", fi.Mode().Perm()))
				}
			}
		}
	}

	// estado y respaldos
	if fi, err := e.modeOf(stateDir); err == nil {
		r.cond(fi.Mode().Perm()&0077 == 0, "D25", "state directory 0700", fmt.Sprintf("mode %o", fi.Mode().Perm()), "FAIL")
	}
	if fi, err := e.modeOf(e.BackupDir); err == nil {
		r.cond(fi.Mode().Perm()&0077 == 0, "D26", "backups directory 0700", fmt.Sprintf("mode %o", fi.Mode().Perm()), "FAIL")
	}
	if err := e.backupDirSafe(""); err != nil {
		r.fail("D27", "backups outside Go modules", err.Error())
	} else {
		r.ok("D27", "backups outside Go modules")
	}

	// LoadCredential exige que la raíz sea «shared» (en contenedores suele ser «private»: las
	// credenciales de systemd no llegan a los servicios y el arranque falla)
	if e.real() {
		if b, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
			shared := false
			for _, ln := range strings.Split(string(b), "\n") {
				f := strings.Fields(ln)
				if len(f) > 6 && f[4] == "/" && strings.HasPrefix(f[6], "shared:") {
					shared = true
				}
			}
			r.cond(shared, "D31", "root mount «shared» (needed by LoadCredential)", "the root is not shared (a container?): LoadCredential will not deliver the credentials; use «mount --make-rshared /» or a real host", "WARN")
		}
	}
	// ejecución (solo con systemd y servicio activo)
	if !e.NoSystemd {
		if out, _ := e.Run("systemctl", "is-active", "secure-executor"); strings.TrimSpace(out) == "active" {
			r.ok("D28", "service active")
			e.runtimeChecks(r)
			if err := e.health(); err != nil {
				r.fail("D30", "health (/health)", err.Error())
			} else {
				r.ok("D30", "health (/health)")
			}
		} else {
			r.warn("D28", "service", "not active ("+strings.TrimSpace(out)+")")
		}
	}
	return r
}

func short(sha string) string {
	if len(sha) < 8 {
		return "?"
	}
	return sha[:8]
}

func gidOf(e *Env, group string) (int, bool) {
	gs, _ := e.groups()
	for _, g := range gs {
		if g.Name == group {
			return g.GID, true
		}
	}
	return 0, false
}

// runtimeChecks verifica directorios y sockets en ejecución (grupos efectivos incluidos).
func (e *Env) runtimeChecks(r *report) {
	n := e.Names
	ag, _ := gidOf(e, n.AgentGrp)
	ad, _ := gidOf(e, n.AdminGrp)
	chk := func(id, path string, wantMode fs.FileMode, wantGID int, what string) {
		fi, err := os.Lstat(e.P(path))
		if err != nil {
			r.fail(id, what, "does not exist: "+path)
			return
		}
		g, _ := fileGID(fi)
		ok := fi.Mode().Perm() == wantMode && (e.NoChown || int(g) == wantGID) // sin root (ensayo) no se compara el GID
		r.cond(ok, id, what, fmt.Sprintf("%s: mode %o group %d (expected %o group %d)", path, fi.Mode().Perm(), g, wantMode, wantGID), "FAIL")
	}
	chk("D29a", filepath.Dir(agentSocket), 0750, ag, "agent socket directory: 0750 group "+n.AgentGrp)
	chk("D29b", agentSocket, 0660, ag, "agent socket: 0660 group "+n.AgentGrp)
	chk("D29c", "/run/secure-executor-admin", 0750, ad, "administrative directory: 0750 group "+n.AdminGrp+" (the agent cannot traverse it)")
	chk("D29d", "/run/secure-executor-admin/admin.sock", 0660, ad, "administrative socket: 0660 group "+n.AdminGrp)
	r.cond(ag != ad, "D29e", "agent and administrative groups differ", "they are the same group", "FAIL")
	if w, ok := e.user(n.Worker); ok {
		_ = w
		r.cond(!contains(e.groupsOf(n.Worker), n.AdminGrp), "D29f", n.Worker+" cannot reach the administrative socket", "member of the administrative group", "FAIL")
	}
}

func (r *report) print(e *Env, quiet bool) {
	for _, c := range r.Checks {
		if quiet && c.Status == "OK" {
			continue
		}
		d := ""
		if c.Detail != "" {
			d = " — " + c.Detail
		}
		e.logf("[%-4s] %s %s%s", c.Status, c.ID, c.Desc, d)
	}
	e.logf("doctor: %d OK, %d WARN, %d FAIL", r.count("OK"), r.count("WARN"), r.count("FAIL"))
}
