package main

// Protección del rollback hacia v0.1 (RC2).
//
// v0.1 NO autentica: cualquier proceso con acceso al socket puede escribir en Brevo. Restaurarlo
// mientras un agente (claude-worker) conserva ese acceso reabriría la escritura sin aprobación.
// Por eso, antes de restaurar un destino v0.1 se exige (y se VERIFICA, no se supone):
//   1. que el estado recuperable: sin operaciones vigentes, en ejecución ni indeterminadas sin conciliar;
//   2. que no haya PROCESOS de agentes con el grupo del socket en sus credenciales EFECTIVAS (/proc, no /etc/group);
//   3. que el acceso del agente al grupo del socket se REVOQUE (acción autorizada con --revoke-agents)
//      y que la revocación quede verificada por tres vías: archivo de grupos, NSS (id -G) y /proc;
//   4. el orden es siempre: comprobar → revocar → verificar → recién entonces instalar artefactos v0.1.
// Si algo falla, no se restaura nada y se devuelve el acceso revocado (v0.2 sigue intacto).
// No hay --force: --revoke-agents autoriza la REVOCACIÓN, no se salta ninguna comprobación.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"example.com/secure-executor/internal/ops"
)

type agentRef struct {
	Name string
	UID  int
}

// legacyTarget: el respaldo restaura un ejecutor SIN política (v0.1: sin autenticación).
func legacyTarget(b *backup) bool {
	pol, exe := false, false
	for _, it := range b.M.Items {
		switch it.Path {
		case pathPolicy:
			pol = it.Exists
		case pathExec:
			exe = it.Exists
		}
	}
	return exe && !pol
}

// targetSocketGroup: grupo del socket del destino = «Group=» de la unidad respaldada.
func (e *Env) targetSocketGroup(b *backup) (string, int, error) {
	name := e.Names.AgentGrp
	for _, it := range b.M.Items {
		if it.Path == pathUnit && it.Exists {
			if data, err := os.ReadFile(filepath.Join(b.Dir, it.Stored)); err == nil {
				for _, ln := range strings.Split(string(data), "\n") {
					if v, ok := strings.CutPrefix(strings.TrimSpace(ln), "Group="); ok && v != "" {
						name = v
					}
				}
			}
		}
	}
	gid, ok := gidOf(e, name)
	if !ok {
		return name, 0, fmt.Errorf("the socket group %q does not exist", name)
	}
	return name, gid, nil
}

// agentRefs: identidades de agente = rol «agent» de la política vigente + la identidad dedicada.
func (e *Env) agentRefs() []agentRef {
	set := map[int]agentRef{}
	if pol, err := e.loadPolicy(); err == nil {
		for _, i := range pol.Identities {
			if i.Role == "agent" {
				if u, ok := e.userByUID(int(i.UID)); ok {
					set[u.UID] = agentRef{u.Name, u.UID}
				}
			}
		}
	}
	if u, ok := e.user(e.Names.Worker); ok {
		set[u.UID] = agentRef{u.Name, u.UID}
	}
	var out []agentRef
	for _, a := range set {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out
}

type procHit struct {
	PID  int
	Comm string
	UID  int
	Why  string
}

func (e *Env) procRoot() string {
	switch {
	case e.ProcRoot != "":
		return e.ProcRoot
	case e.real():
		return "/proc"
	}
	return e.P("/proc")
}

func ints(f []string) []int {
	var out []int
	for _, x := range f {
		if n, err := strconv.Atoi(x); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// scanProcs examina las credenciales EFECTIVAS de los procesos vivos (Uid/Gid/Groups de
// /proc/PID/status): procesos de identidades de agente que TENGAN el grupo del socket (primario o
// suplementario) en sus credenciales, aunque /etc/group no lo diga.
func (e *Env) scanProcs(sockGID int, agents []agentRef) ([]procHit, error) {
	ents, err := os.ReadDir(e.procRoot())
	if err != nil && !e.real() && e.ProcRoot == "" && errors.Is(err, fs.ErrNotExist) {
		return nil, nil // raíz de ensayo sin /proc: no hay procesos que examinar
	}
	if err != nil {
		return nil, fmt.Errorf("cannot examine the processes (%s): %w", e.procRoot(), err)
	}
	ag := map[int]bool{}
	for _, a := range agents {
		ag[a.UID] = true
	}
	var hits []procHit
	for _, d := range ents {
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(e.procRoot(), d.Name(), "status"))
		if err != nil {
			continue // terminó entre medias
		}
		var uids, gids, groups []int
		comm := ""
		for _, ln := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(ln, ":")
			if !ok {
				continue
			}
			switch k {
			case "Name":
				comm = strings.TrimSpace(v)
			case "Uid":
				uids = ints(strings.Fields(v))
			case "Gid":
				gids = ints(strings.Fields(v))
			case "Groups":
				groups = ints(strings.Fields(v))
			}
		}
		if len(uids) == 0 {
			continue
		}
		isAgent := false
		for _, u := range uids {
			isAgent = isAgent || ag[u]
		}
		hasGrp := false
		for _, g := range append(append([]int{}, gids...), groups...) {
			hasGrp = hasGrp || g == sockGID
		}
		// Solo cuentan los procesos de IDENTIDADES DE AGENTE (rol «agent» de la política y claude-worker)
		// que tengan el grupo del socket en sus credenciales EFECTIVAS (Uid/Gid/Groups reales): un proceso
		// del agente sin ese grupo no puede conectar al socket de v0.1 (el kernel se lo niega). Los demás
		// usuarios con acceso (p. ej. el operador) recuperan con v0.1 el acceso que ya tenían antes de migrar.
		if hasGrp && isAgent {
			hits = append(hits, procHit{pid, clean(comm, 24), uids[0], "process of an agent identity with the socket group in its effective credentials"})
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].PID < hits[j].PID })
	return hits, nil
}

func clean(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		if b.Len() >= max {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// membership: ¿tiene el usuario el grupo según el archivo y según NSS?
type membership struct {
	File, NSS, Primary bool
	NSSKnown           bool
}

func (e *Env) nssGroupIDs(user string) ([]int, bool, error) {
	if e.NSSGroups != nil {
		g, err := e.NSSGroups(user)
		return g, true, err
	}
	if !e.real() {
		return nil, false, nil
	}
	out, err := e.Run("id", "-G", user)
	if err != nil {
		return nil, true, fmt.Errorf("id -G %s: %w", user, err)
	}
	return ints(strings.Fields(out)), true, nil
}

func (e *Env) memberOf(user string, gid int) (membership, error) {
	var m membership
	if u, ok := e.user(user); ok && u.GID == gid {
		m.Primary = true
	}
	for _, g := range e.groupsOf(user) {
		if x, ok := gidOf(e, g); ok && x == gid {
			m.File = true
		}
	}
	ids, known, err := e.nssGroupIDs(user)
	if err != nil {
		return m, err
	}
	m.NSSKnown = known
	for _, g := range ids {
		m.NSS = m.NSS || g == gid
	}
	return m, nil
}

type revocation struct {
	Group   string
	GID     int
	Revoked []agentRef
}

type blocker struct{ ID, State, Why string }

// stateBlockers: operaciones cuyo estado NO se puede recuperar de forma segura al volver a v0.1.
func (e *Env) stateBlockers() ([]blocker, error) {
	dir := e.P(stateDir + "/operations")
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("cannot check the state of the operations (%w): run as root", err)
	}
	var out []blocker
	now := e.Now()
	for _, d := range ents {
		if !strings.HasSuffix(d.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(d.Name(), ".json")
		b, err := os.ReadFile(filepath.Join(dir, d.Name()))
		if err != nil {
			return nil, fmt.Errorf("cannot read the record %s: %w", id, err)
		}
		var r ops.Record
		if json.Unmarshal(b, &r) != nil {
			out = append(out, blocker{id, "?", "unreadable record: its state cannot be recovered"})
			continue
		}
		switch {
		case r.State == ops.Executing:
			out = append(out, blocker{id, string(r.State), "write in progress: the result would be lost"})
		case r.State == ops.Pending && now.Before(r.ExpiresAt):
			out = append(out, blocker{id, string(r.State), "still pending: reject it or wait for it to expire"})
		case r.State == ops.Indeterminate && r.Reconciled == nil:
			out = append(out, blocker{id, string(r.State), "indeterminate and not reconciled: v0.1 would allow it to be duplicated"})
		}
	}
	return out, nil
}

// verifyNoAgentAccess: revalida por las tres vías (archivo, NSS, /proc). Devuelve los problemas.
func (e *Env) verifyNoAgentAccess(group string, gid int, agents []agentRef) []string {
	var probs []string
	for _, a := range agents {
		m, err := e.memberOf(a.Name, gid)
		switch {
		case err != nil:
			probs = append(probs, fmt.Sprintf("%s: could not verify effective membership (%v)", a.Name, err))
		case m.File:
			probs = append(probs, fmt.Sprintf("%s is still in group %s according to the group file", a.Name, group))
		case m.NSS:
			probs = append(probs, fmt.Sprintf("%s is still in group %s according to NSS (id -G)", a.Name, group))
		case m.Primary:
			probs = append(probs, fmt.Sprintf("%s has %s as its PRIMARY group: it cannot be revoked without changing its primary group", a.Name, group))
		}
	}
	hits, err := e.scanProcs(gid, agents)
	if err != nil {
		probs = append(probs, err.Error())
	}
	for _, h := range hits {
		probs = append(probs, fmt.Sprintf("process %d (%s, uid %d): %s", h.PID, h.Comm, h.UID, h.Why))
	}
	return probs
}

func (e *Env) runCmd(name string, args ...string) error {
	if e.DryRun {
		e.logf("DRY: %s %s", name, strings.Join(args, " "))
		return nil
	}
	if out, err := e.Run(name, args...); err != nil {
		return fmt.Errorf("%s %s: %v %s", name, strings.Join(args, " "), err, clean(out, 160))
	}
	return nil
}

// regrant devuelve el acceso revocado (solo cuando v0.2 sigue/vuelve a estar en pie).
func (e *Env) regrant(rv *revocation) {
	if rv == nil || e.DryRun {
		return
	}
	for _, a := range rv.Revoked {
		if err := e.runCmd("usermod", "-aG", rv.Group, a.Name); err != nil {
			e.logf("! could not put %s back in group %s: %v (use «agent-access grant»)", a.Name, rv.Group, err)
			continue
		}
		e.step("access of %s to group %s restored (v0.2 is still active)", a.Name, rv.Group)
	}
}

// revokeAgents revoca (con verificación) el acceso de los agentes al grupo del socket.
// Orden: comprobar procesos → revocar → verificar por 3 vías. Si falla, devuelve lo revocado
// para que el llamante lo restituya.
func (e *Env) revokeAgents(group string, gid int, agents []agentRef) (*revocation, error) {
	rv := &revocation{Group: group, GID: gid}
	for _, a := range agents {
		m, err := e.memberOf(a.Name, gid)
		if err != nil {
			return rv, fmt.Errorf("could not check the effective membership of %s: %w", a.Name, err)
		}
		if m.Primary {
			return rv, fmt.Errorf("%s has %s as its primary group: revocation is impossible without changing its primary group", a.Name, group)
		}
		if !m.File && !m.NSS {
			continue
		}
		if !m.File && m.NSS {
			return rv, fmt.Errorf("%s belongs to %s through NSS (not /etc/group): it cannot be revoked with gpasswd", a.Name, group)
		}
		e.step("remove %s from group %s", a.Name, group)
		if err := e.runCmd("gpasswd", "-d", a.Name, group); err != nil {
			return rv, fmt.Errorf("revocation failed: %w", err)
		}
		rv.Revoked = append(rv.Revoked, a)
	}
	if e.DryRun {
		return rv, nil
	}
	if probs := e.verifyNoAgentAccess(group, gid, agents); len(probs) > 0 {
		return rv, fmt.Errorf("the revocation could not be verified: %s", strings.Join(probs, "; "))
	}
	return rv, nil
}

type rollbackEntry struct {
	Time         string   `json:"ts"`
	Backup       string   `json:"backup"`
	Legacy       bool     `json:"target_legacy"`
	SocketGroup  string   `json:"socket_group,omitempty"`
	Agents       []string `json:"agents,omitempty"`
	BlockedProcs int      `json:"blocking_processes,omitempty"`
	BlockedOps   int      `json:"blocking_operations,omitempty"`
	Revoked      []string `json:"revoked,omitempty"`
	Outcome      string   `json:"outcome"`
	Error        string   `json:"error,omitempty"`
	Operator     string   `json:"operator_uid,omitempty"`
}

// logRollback añade una línea JSON (sin credenciales ni contenido) a <respaldos>/rollback.log (0600).
func (e *Env) logRollback(en *rollbackEntry) {
	if e.DryRun || en == nil {
		return
	}
	en.Time = e.Now().UTC().Format(time.RFC3339)
	if v := os.Getenv("SUDO_UID"); v != "" {
		en.Operator = v
	}
	en.Error = clean(en.Error, 400)
	b, _ := json.Marshal(en)
	p := filepath.Join(e.P(e.BackupDir), "rollback.log")
	_ = os.MkdirAll(filepath.Dir(p), 0700)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

// guardLegacyRollback aplica los controles del rollback hacia v0.1. No cambia nada salvo la
// revocación (que revierte si no queda verificada).
func (e *Env) guardLegacyRollback(b *backup, authorized bool, en *rollbackEntry) (*revocation, error) {
	group, gid, err := e.targetSocketGroup(b)
	if err != nil {
		return nil, err
	}
	en.SocketGroup = group
	agents := e.agentRefs()
	for _, a := range agents {
		en.Agents = append(en.Agents, fmt.Sprintf("%s(%d)", a.Name, a.UID))
	}
	e.step("target v0.1 (no authentication): the socket group is %s; agent identities: %v", group, en.Agents)
	// 1) estado recuperable
	bl, err := e.stateBlockers()
	if err != nil {
		return nil, err
	}
	if len(bl) > 0 {
		en.BlockedOps = len(bl)
		var m []string
		for _, x := range bl {
			m = append(m, fmt.Sprintf("%s [%s]: %s", x.ID, x.State, x.Why))
		}
		return nil, fmt.Errorf("rollback to v0.1 BLOCKED: there are operations whose state cannot be recovered safely:\n  %s", strings.Join(m, "\n  "))
	}
	// 2) procesos con acceso efectivo
	hits, err := e.scanProcs(gid, agents)
	if err != nil {
		return nil, err
	}
	if len(hits) > 0 {
		en.BlockedProcs = len(hits)
		var m []string
		for _, h := range hits {
			m = append(m, fmt.Sprintf("pid %d (%s, uid %d): %s", h.PID, h.Comm, h.UID, h.Why))
		}
		return nil, fmt.Errorf("rollback to v0.1 BLOCKED: there are processes with effective access to the old socket; end the agent's sessions (e.g. «loginctl terminate-user USER», «systemctl stop» of its run-u*.service unit or «pkill -KILL -u USER»; a leftover «systemd --user» also counts) and repeat:\n  %s", strings.Join(m, "\n  "))
	}
	// 3) revocación autorizada
	var pend []agentRef
	for _, a := range agents {
		m, err := e.memberOf(a.Name, gid)
		if err != nil {
			return nil, fmt.Errorf("could not check the effective membership of %s: %w", a.Name, err)
		}
		if m.File || m.NSS || m.Primary {
			pend = append(pend, a)
		}
	}
	if len(pend) > 0 && !authorized {
		var n []string
		for _, a := range pend {
			n = append(n, a.Name)
		}
		return nil, fmt.Errorf("rollback to v0.1 BLOCKED: %v still has/have access to group %s and v0.1 lets anyone with it write without approval. Authorise the REVOCATION of that access with --revoke-agents (it skips no check)", n, group)
	}
	rv, err := e.revokeAgents(group, gid, agents)
	if err != nil {
		e.regrant(rv) // v0.2 sigue intacto: se devuelve lo revocado
		return nil, err
	}
	for _, a := range rv.Revoked {
		en.Revoked = append(en.Revoked, a.Name)
	}
	return rv, nil
}

// prepareLegacyRecovery: recuperación AUTOMÁTICA hacia v0.1 (p. ej. upgrade fallido). No puede
// negarse a restaurar, pero sí a ARRANCAR v0.1: revoca (con verificación) y devuelve si es seguro iniciarlo.
func (e *Env) prepareLegacyRecovery(b *backup) (safeToStart bool, why string) {
	group, gid, err := e.targetSocketGroup(b)
	if err != nil {
		return false, err.Error()
	}
	agents := e.agentRefs()
	rv, err := e.revokeAgents(group, gid, agents)
	_ = rv
	if err != nil {
		return false, err.Error()
	}
	if probs := e.verifyNoAgentAccess(group, gid, agents); len(probs) > 0 {
		return false, strings.Join(probs, "; ")
	}
	return true, ""
}

// ---------- agent-access: estado, revocación y concesión manuales ----------

func (e *Env) agentAccessStatus(groupName string) error {
	if groupName == "" {
		groupName = e.Names.AgentGrp
	}
	gid, ok := gidOf(e, groupName)
	if !ok {
		return fmt.Errorf("group %s does not exist", groupName)
	}
	agents := e.agentRefs()
	e.logf("agent socket group: %s (gid %d)", groupName, gid)
	if len(agents) == 0 {
		e.logf("no agent identities")
	}
	bad := 0
	for _, a := range agents {
		m, err := e.memberOf(a.Name, gid)
		st := "NO access"
		switch {
		case err != nil:
			st = "NOT VERIFIABLE: " + err.Error()
			bad++
		case m.File || m.NSS || m.Primary:
			st = fmt.Sprintf("HAS access (file=%v nss=%v primary=%v)", m.File, m.NSS, m.Primary)
			bad++
		}
		mode := ""
		if _, ok := e.isDirectAgent(a.Name, a.UID); ok {
			mode = " [DIRECT MODE: no isolation]"
		}
		e.logf("  agent %s (uid %d)%s: %s", a.Name, a.UID, mode, st)
	}
	hits, err := e.scanProcs(gid, agents)
	if err != nil {
		return err
	}
	for _, h := range hits {
		e.logf("  process %d (%s, uid %d): %s", h.PID, h.Comm, h.UID, h.Why)
	}
	e.logf("processes with effective access: %d", len(hits))
	return nil
}

func (e *Env) agentAccessSet(grant bool, groupName string) error {
	if groupName == "" {
		groupName = e.Names.AgentGrp
	}
	gid, ok := gidOf(e, groupName)
	if !ok {
		return fmt.Errorf("group %s does not exist", groupName)
	}
	agents := e.agentRefs()
	if len(agents) == 0 {
		return errors.New("there are no agent identities")
	}
	if grant {
		for _, a := range agents {
			if err := e.runCmd("usermod", "-aG", groupName, a.Name); err != nil {
				return err
			}
			e.step("%s added to %s", a.Name, groupName)
		}
		return nil
	}
	hits, err := e.scanProcs(gid, agents)
	if err != nil {
		return err
	}
	if len(hits) > 0 {
		return fmt.Errorf("there are %d process(es) with effective access (e.g. pid %d): end them before revoking (live processes keep their groups)", len(hits), hits[0].PID)
	}
	if _, err := e.revokeAgents(groupName, gid, agents); err != nil {
		return err
	}
	e.logf("✓ agents' access to group %s revoked and verified", groupName)
	return nil
}
