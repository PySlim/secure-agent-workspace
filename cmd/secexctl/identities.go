package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

type passwdEnt struct {
	Name        string
	UID, GID    int
	Home, Shell string
}

type groupEnt struct {
	Name    string
	GID     int
	Members []string
}

func (e *Env) passwd() ([]passwdEnt, error) {
	b, err := os.ReadFile(e.P("/etc/passwd"))
	if err != nil {
		return nil, err
	}
	var out []passwdEnt
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Split(ln, ":")
		if len(f) < 7 {
			continue
		}
		u, _ := strconv.Atoi(f[2])
		g, _ := strconv.Atoi(f[3])
		out = append(out, passwdEnt{f[0], u, g, f[5], f[6]})
	}
	return out, nil
}

func (e *Env) groups() ([]groupEnt, error) {
	b, err := os.ReadFile(e.P("/etc/group"))
	if err != nil {
		return nil, err
	}
	var out []groupEnt
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Split(ln, ":")
		if len(f) < 4 {
			continue
		}
		g, _ := strconv.Atoi(f[2])
		var mem []string
		if f[3] != "" {
			mem = strings.Split(f[3], ",")
		}
		out = append(out, groupEnt{f[0], g, mem})
	}
	return out, nil
}

func (e *Env) user(name string) (passwdEnt, bool) {
	us, _ := e.passwd()
	for _, u := range us {
		if u.Name == name {
			return u, true
		}
	}
	return passwdEnt{}, false
}

func (e *Env) userByUID(uid int) (passwdEnt, bool) {
	us, _ := e.passwd()
	for _, u := range us {
		if u.UID == uid {
			return u, true
		}
	}
	return passwdEnt{}, false
}

func (e *Env) groupExists(name string) bool {
	gs, _ := e.groups()
	for _, g := range gs {
		if g.Name == name {
			return true
		}
	}
	return false
}

// groupsOf devuelve el grupo primario y los suplementarios de un usuario.
func (e *Env) groupsOf(name string) []string {
	u, ok := e.user(name)
	if !ok {
		return nil
	}
	gs, _ := e.groups()
	var out []string
	for _, g := range gs {
		if g.GID == u.GID {
			out = append(out, g.Name)
			continue
		}
		for _, m := range g.Members {
			if m == name {
				out = append(out, g.Name)
			}
		}
	}
	return out
}

// Grupos con privilegios administrativos o equivalentes (escalamiento).
var privilegedGroups = []string{"wheel", "sudo", "admin", "root", "docker", "podman", "lxd", "libvirt", "kvm", "disk", "adm", "shadow", "kmem", "systemd-journal", "staff"}

func (e *Env) privilegedMembership(name string, allow ...string) []string {
	var bad []string
	for _, g := range e.groupsOf(name) {
		ok := false
		for _, a := range allow {
			ok = ok || a == g
		}
		for _, p := range privilegedGroups {
			if p == g && !ok {
				bad = append(bad, g)
			}
		}
		if g == e.Names.AdminGrp && !ok {
			bad = append(bad, g)
		}
	}
	return bad
}

func (e *Env) nologinShell() string {
	for _, s := range []string{"/usr/sbin/nologin", "/usr/bin/nologin", "/sbin/nologin"} {
		if e.exists(s) {
			return s
		}
	}
	return "/usr/sbin/nologin"
}

// ensureIdentities crea (si faltan) los grupos y usuarios del modelo y verifica que ni el
// agente (claude-worker) ni el servicio pertenezcan a grupos privilegiados. NUNCA retira
// miembros de grupos: si hay una pertenencia peligrosa, falla.
func (e *Env) ensureIdentities() error {
	n := e.Names
	run := func(name string, args ...string) error {
		if e.DryRun {
			e.logf("DRY: %s %s", name, strings.Join(args, " "))
			return nil
		}
		if out, err := e.Run(name, args...); err != nil {
			return fmt.Errorf("%s %s: %v %s", name, strings.Join(args, " "), err, out)
		}
		return nil
	}
	for _, g := range []string{n.AgentGrp, n.AdminGrp} {
		if !e.groupExists(g) {
			e.step("create group %s", g)
			if err := run("groupadd", "--system", g); err != nil {
				return err
			}
		}
	}
	if _, ok := e.user(n.Svc); ok {
		if !contains(e.groupsOf(n.Svc), n.AdminGrp) { // p. ej. el usuario de v0.1: debe poder asignar el grupo al socket
			e.step("add %s to group %s (needed to assign it the administrative socket)", n.Svc, n.AdminGrp)
			if err := run("usermod", "-aG", n.AdminGrp, n.Svc); err != nil {
				return err
			}
		}
	} else {
		e.step("create service user %s", n.Svc)
		if err := run("useradd", "--system", "--no-create-home", "--shell", e.nologinShell(), "--gid", n.AgentGrp, "--groups", n.AdminGrp, "--comment", "Secure Executor", n.Svc); err != nil {
			return err
		}
	}
	if _, ok := e.user(n.Worker); !ok {
		e.step("create dedicated identity %s (no wheel/sudo/docker; only group %s)", n.Worker, n.AgentGrp)
		if err := run("useradd", "--create-home", "--home-dir", "/home/"+n.Worker, "--shell", "/bin/bash", "--user-group", "--groups", n.AgentGrp, "--comment", "Claude Code (isolated)", n.Worker); err != nil {
			return err
		}
	} else if !contains(e.groupsOf(n.Worker), n.AgentGrp) {
		e.step("add %s to group %s", n.Worker, n.AgentGrp)
		if err := run("usermod", "-aG", n.AgentGrp, n.Worker); err != nil {
			return err
		}
	}
	// Estas comprobaciones se hacen IGUAL en dry-run y en ejecución real (F-B1-3): un usuario que se crearía no existe todavía y
	// nace sin grupos privilegiados; uno existente se evalúa con su pertenencia real. El dry-run jamás debe aceptar lo que la
	// ejecución efectiva rechazaría desde el mismo estado.
	if bad := e.privilegedMembership(n.Worker); len(bad) > 0 {
		return fmt.Errorf("identity %s belongs to privileged groups %v: stopping (remove them by hand; the installer never changes existing memberships)", n.Worker, bad)
	}
	if bad := e.privilegedMembership(n.Svc, n.AdminGrp); len(bad) > 0 {
		return fmt.Errorf("service user %s belongs to privileged groups %v", n.Svc, bad)
	}
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
