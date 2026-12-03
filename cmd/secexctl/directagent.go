package main

// SECEX-IDENTITY-001: agentes en MODO DIRECTO.
//
// El modo AISLADO (predeterminado) ejecuta Claude Code como la identidad dedicada claude-worker, sin wheel/sudo/docker.
// El modo DIRECTO registra como agente un usuario Unix YA EXISTENTE (p. ej. la cuenta personal del operador) para que use
// secure-exec desde su propia sesión. Ese usuario puede tener vías de escalamiento (wheel, docker, sudo…): en ese caso la
// separación agente/aprobador NO resiste a un agente comprometido; la aprobación humana y la auditoría siguen protegiendo
// frente a errores y operaciones accidentales, pero no son una frontera de seguridad fuerte. Por eso:
//
//   - el registro es una orden administrativa explícita (change propose register-direct → change apply), con la frase de
//     confirmación ampliada «… SIN-AISLAMIENTO» y la aceptación del riesgo dentro de la propia propuesta firmada por hash;
//   - la identidad nace SIN permisos (cada permiso se concede después con «change propose grant», uno a uno);
//   - nunca recibe operations.approve, no puede ser root, ni el usuario de servicio, ni un aprobador, ni la identidad
//     dedicada, ni pertenecer al grupo administrativo;
//   - el registro de identidades directas (direct-agents.json) lo lee SOLO esta herramienta: el servicio sigue autorizando por
//     UID con la misma política (formato sin cambios), así que no hace falta actualizar el ejecutable del servicio;
//   - doctor rebaja a AVISO (no a OK) los grupos privilegiados SOLO de las identidades registradas así; cualquier otro agente
//     privilegiado sigue siendo FALLO (el modo aislado no se degrada en silencio);
//   - la baja (revoke-direct) solo actúa sobre identidades registradas en modo directo: claude-worker y los aprobadores no se
//     tocan por esta vía.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"example.com/secure-executor/internal/auth"
)

const (
	pathDirectAgents = "/etc/secure-executor/direct-agents.json"

	kindRegisterDirect = "identity.register-direct"
	kindRevokeDirect   = "identity.revoke-direct"

	// riskToken se añade a la frase de confirmación del registro directo: el operador lo escribe a mano.
	riskToken = "NO-ISOLATION"

	minPersonUID = 1000
)

// directAgent: una identidad registrada en modo directo (sin secretos).
type directAgent struct {
	Identity         string   `json:"identity"`
	UID              uint32   `json:"uid"`
	RegisteredAt     string   `json:"registered_at"`
	ProposalSHA256   string   `json:"proposal_sha256"`
	RiskAcknowledged bool     `json:"risk_acknowledged"`
	PrivilegedGroups []string `json:"privileged_groups_at_registration"`
}

type directRegistry struct {
	Version int           `json:"version"`
	Agents  []directAgent `json:"agents"`
}

func (r *directRegistry) find(name string) *directAgent {
	for i := range r.Agents {
		if r.Agents[i].Identity == name {
			return &r.Agents[i]
		}
	}
	return nil
}

// loadDirect: registro vigente; si no existe, uno vacío (instalaciones previas: modo aislado únicamente).
func (e *Env) loadDirect() (*directRegistry, error) {
	b, err := e.read(pathDirectAgents)
	if isNotExist(err) {
		return &directRegistry{Version: 1, Agents: []directAgent{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var r directRegistry
	if err := strictDecode(b, &r); err != nil {
		return nil, fmt.Errorf("%s invalid: %w", pathDirectAgents, err)
	}
	if r.Version != 1 {
		return nil, fmt.Errorf("%s: version %d not supported", pathDirectAgents, r.Version)
	}
	if r.Agents == nil {
		r.Agents = []directAgent{}
	}
	seen := map[string]bool{}
	for _, a := range r.Agents {
		if a.Identity == "" || seen[a.Identity] || !a.RiskAcknowledged {
			return nil, fmt.Errorf("%s: invalid or duplicate entry (%q)", pathDirectAgents, a.Identity)
		}
		seen[a.Identity] = true
	}
	return &r, nil
}

func directBytes(r *directRegistry) ([]byte, error) {
	sort.Slice(r.Agents, func(i, j int) bool { return r.Agents[i].Identity < r.Agents[j].Identity })
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// isDirectAgent: ¿está la identidad (nombre y UID) registrada en modo directo? Un registro ilegible cuenta como «no».
func (e *Env) isDirectAgent(name string, uid int) (*directAgent, bool) {
	r, err := e.loadDirect()
	if err != nil {
		return nil, false
	}
	a := r.find(name)
	if a == nil || int(a.UID) != uid {
		return nil, false
	}
	return a, true
}

// escalationGroups: grupos privilegiados por /etc/group Y por NSS (id -G), sin duplicados.
func (e *Env) escalationGroups(user string) []string {
	set := map[string]bool{}
	for _, g := range e.privilegedMembership(user) {
		set[g] = true
	}
	if ids, known, err := e.nssGroupIDs(user); known && err == nil {
		gs, _ := e.groups()
		for _, id := range ids {
			for _, g := range gs {
				if g.GID != id {
					continue
				}
				for _, p := range append(append([]string{}, privilegedGroups...), e.Names.AdminGrp) {
					if g.Name == p {
						set[g.Name] = true
					}
				}
			}
		}
	}
	return sortedKeys(set)
}

// ---------- planes ----------

func (e *Env) planRegisterDirect(c *changeProposal) (*changePlan, error) {
	n := e.Names
	if !c.AcceptNoIsolation {
		return nil, errors.New("registering in direct mode requires explicitly accepting the lack of isolation (--accept-no-isolation)")
	}
	u, ok := e.user(c.Identity)
	if !ok {
		return nil, fmt.Errorf("user %q does not exist on the system (direct mode only registers existing users; it creates no accounts)", c.Identity)
	}
	if c.UID == nil || uint32(u.UID) != *c.UID {
		return nil, fmt.Errorf("the UID of %q on the system (%d) does not match the proposal's: not registered", c.Identity, u.UID)
	}
	switch {
	case u.UID == 0:
		return nil, errors.New("root cannot be an agent")
	case u.UID < minPersonUID:
		return nil, fmt.Errorf("uid %d < %d: direct mode only accepts personal accounts, not system accounts", u.UID, minPersonUID)
	case u.Name == n.Worker:
		return nil, fmt.Errorf("%s is the ISOLATED mode identity: it is not registered as a direct agent", n.Worker)
	case u.Name == n.Svc:
		return nil, errors.New("the service user cannot be an agent")
	}
	if m, err := e.memberOf(u.Name, mustGID(e, n.AdminGrp)); err == nil && (m.File || m.NSS || m.Primary) {
		return nil, fmt.Errorf("%s belongs to the administrative group %s: an agent must never reach the approval channel (remove it first)", u.Name, n.AdminGrp)
	} else if err != nil {
		return nil, fmt.Errorf("could not verify the membership of %s in the administrative group: %w", u.Name, err)
	}
	pol, err := e.loadPolicy()
	if err != nil {
		return nil, err
	}
	for _, i := range pol.Identities {
		if i.Name == u.Name || int(i.UID) == u.UID {
			return nil, fmt.Errorf("the policy already contains %q (uid %d, role %s): not registered again", i.Name, i.UID, i.Role)
		}
	}
	reg, err := e.loadDirect()
	if err != nil {
		return nil, err
	}
	if reg.find(u.Name) != nil {
		return nil, fmt.Errorf("%q is already in %s but not in the policy: check the state with «doctor» before going on", u.Name, pathDirectAgents)
	}
	if err := pol.ensureIdentity(u.Name, uint32(u.UID), auth.RoleAgent); err != nil {
		return nil, err
	}
	cat, err := e.loadCatalog()
	if err != nil {
		return nil, err
	}
	pb, err := policyBytes(pol, cat)
	if err != nil {
		return nil, err
	}
	priv := e.escalationGroups(u.Name)
	reg.Agents = append(reg.Agents, directAgent{Identity: u.Name, UID: uint32(u.UID), RiskAcknowledged: true, PrivilegedGroups: nz(priv)})
	// RegisteredAt y ProposalSHA256 se fijan al aplicar (no forman parte de la huella del plan: el plan se recalcula).
	rb, err := directBytes(reg)
	if err != nil {
		return nil, err
	}
	sockMember := false
	if gid, ok := gidOf(e, n.AgentGrp); ok {
		if m, err := e.memberOf(u.Name, gid); err == nil {
			sockMember = m.File || m.NSS || m.Primary
		}
	}
	var s strings.Builder
	fmt.Fprintf(&s, "  Identity:                %s (uid %d, EXISTING user)\n", u.Name, u.UID)
	fmt.Fprintf(&s, "  Mode:                    DIRECT (the agent runs in the session of %s, without the isolated identity %s)\n", u.Name, n.Worker)
	fmt.Fprintf(&s, "  Role:                    agent (never operations.approve; the approvers do not change: %s)\n", strings.Join(approverNames(pol), ", "))
	fmt.Fprintf(&s, "  Operations granted:      NONE (granted later, one by one, with «change propose grant»)\n")
	if sockMember {
		fmt.Fprintf(&s, "  Agent socket:            already in group %s\n", n.AgentGrp)
	} else {
		fmt.Fprintf(&s, "  Agent socket:            %s is ADDED to group %s (effective at its next session)\n", u.Name, n.AgentGrp)
	}
	fmt.Fprintf(&s, "  Other groups:            unchanged (wheel, docker and the rest are not touched)\n")
	if len(priv) > 0 {
		fmt.Fprintf(&s, "  PRIVILEGED GROUPS:       %s\n", strings.Join(priv, ", "))
	} else {
		fmt.Fprintf(&s, "  Privileged groups:       none detected (sudoers without a group, capabilities or setuid are NOT detected here)\n")
	}
	fmt.Fprintf(&s, "  ┌─ ACCEPTED RISK ───────────────────────────────────────────────────────────────────\n")
	fmt.Fprintf(&s, "  │ In direct mode there is NO isolation against a compromised agent: a process of %s\n", u.Name)
	fmt.Fprintf(&s, "  │ that can raise privileges (sudo, docker…) can read credentials, alter the policy\n")
	fmt.Fprintf(&s, "  │ or approve its own operations. Human approval and the audit protect against\n")
	fmt.Fprintf(&s, "  │ mistakes and accidental operations; they are NOT a strong security boundary.\n")
	fmt.Fprintf(&s, "  │ The isolated mode (%s) is still available and does not change.\n", n.Worker)
	fmt.Fprintf(&s, "  └───────────────────────────────────────────────────────────────────────────────────\n")
	pl := &changePlan{identity: u.Name, summary: s.String(), files: []planFile{{pathPolicy, pb}, {pathDirectAgents, rb}}}
	if !sockMember {
		pl.groupAdd = u.Name
	}
	return pl, nil
}

func mustGID(e *Env, group string) int {
	if g, ok := gidOf(e, group); ok {
		return g
	}
	return -1
}

// liveOpsOf: operaciones (Brevo y base de datos) de un UID cuyo estado impide retirar la identidad sin perder trazabilidad.
func (e *Env) liveOpsOf(uid uint32) ([]string, error) {
	var out []string
	now := e.Now()
	for _, d := range []string{"operations", "operations-db"} {
		dir := e.P(stateDir + "/" + d)
		ents, err := os.ReadDir(dir)
		if isNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("cannot check %s (%w): run as root", d, err)
		}
		for _, x := range ents {
			if !strings.HasSuffix(x.Name(), ".json") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, x.Name()))
			if err != nil {
				return nil, err
			}
			var r struct {
				ID        string               `json:"id"`
				State     string               `json:"state"`
				Requester struct{ UID uint32 } `json:"requester"`
				ExpiresAt time.Time            `json:"expires_at"`
				Recon     json.RawMessage      `json:"reconciliation"`
			}
			if json.Unmarshal(b, &r) != nil {
				return nil, fmt.Errorf("unreadable record %s/%s: check it before removing identities", d, x.Name())
			}
			if r.Requester.UID != uid {
				continue
			}
			recon := len(bytes.TrimSpace(r.Recon)) > 0 && string(bytes.TrimSpace(r.Recon)) != "null"
			switch {
			case r.State == "executing":
				out = append(out, r.ID+" [executing]")
			case r.State == "pending" && now.Before(r.ExpiresAt):
				out = append(out, r.ID+" [pending]")
			case r.State == "indeterminate" && !recon:
				out = append(out, r.ID+" [indeterminate, not reconciled]")
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func (e *Env) planRevokeDirect(c *changeProposal) (*changePlan, error) {
	reg, err := e.loadDirect()
	if err != nil {
		return nil, err
	}
	ent := reg.find(c.Identity)
	if ent == nil {
		return nil, fmt.Errorf("%q is not registered in direct mode: this command only removes direct identities (%s and the approvers are not managed here)", c.Identity, e.Names.Worker)
	}
	pol, err := e.loadPolicy()
	if err != nil {
		return nil, err
	}
	for _, i := range pol.Identities {
		if i.Name == c.Identity && (i.UID != ent.UID || i.Role != auth.RoleAgent) {
			return nil, fmt.Errorf("the policy has %q with uid %d and role %s, different from the direct registry (uid %d): not removed automatically", i.Name, i.UID, i.Role, ent.UID)
		}
	}
	live, err := e.liveOpsOf(ent.UID)
	if err != nil {
		return nil, err
	}
	if len(live) > 0 {
		return nil, fmt.Errorf("%s has live operations: %s. Cancel, reject or reconcile them, or wait for them to expire, before removing the identity", c.Identity, strings.Join(live, ", "))
	}
	var keepIDs []polIdentity
	for _, i := range pol.Identities {
		if i.Name != c.Identity {
			keepIDs = append(keepIDs, i)
		}
	}
	var keepG []polGrant
	var droppedAcc []string
	for _, g := range pol.Grants {
		if g.Identity == c.Identity {
			droppedAcc = append(droppedAcc, fmt.Sprintf("%s: %s", g.Account, strings.Join(g.Operations, ", ")))
			continue
		}
		keepG = append(keepG, g)
	}
	var droppedConn, approvalsGone []string
	if pol.ConnectionGrants != nil {
		var conns []string
		for _, g := range *pol.ConnectionGrants {
			if g.Identity == c.Identity {
				droppedConn = append(droppedConn, fmt.Sprintf("%s: %s", g.Connection, strings.Join(g.Operations, ", ")))
				conns = append(conns, g.Connection)
				pol.connRevoke(g.Identity, g.Connection, g.Operations)
			}
		}
		for _, cn := range conns {
			for _, a := range pol.dropApprovals(cn) {
				approvalsGone = append(approvalsGone, a+"@"+cn)
			}
		}
	}
	pol.Identities, pol.Grants = keepIDs, keepG
	cat, err := e.loadCatalog()
	if err != nil {
		return nil, err
	}
	pb, err := policyBytes(pol, cat)
	if err != nil {
		return nil, err
	}
	var rest []directAgent
	for _, a := range reg.Agents {
		if a.Identity != c.Identity {
			rest = append(rest, a)
		}
	}
	reg.Agents = nz(rest)
	rb, err := directBytes(reg)
	if err != nil {
		return nil, err
	}
	inSock := false
	if gid, ok := gidOf(e, e.Names.AgentGrp); ok {
		if m, err := e.memberOf(c.Identity, gid); err == nil {
			if m.Primary {
				return nil, fmt.Errorf("%s has %s as its PRIMARY group: socket access cannot be removed without changing its primary group", c.Identity, e.Names.AgentGrp)
			}
			inSock = m.File
		}
	}
	none := func(l []string) string {
		if len(l) == 0 {
			return "(none)"
		}
		return strings.Join(l, " | ")
	}
	var s strings.Builder
	fmt.Fprintf(&s, "  Identity:                %s (uid %d, DIRECT mode)\n", c.Identity, ent.UID)
	fmt.Fprintf(&s, "  REMOVED from the policy together with all its operations:\n")
	fmt.Fprintf(&s, "    Brevo accounts:        %s\n", none(droppedAcc))
	fmt.Fprintf(&s, "    connections:           %s\n", none(droppedConn))
	if len(approvalsGone) > 0 {
		fmt.Fprintf(&s, "  Also removed: the approval of connections nobody can write to any more: %s\n", strings.Join(approvalsGone, ", "))
	}
	if inSock {
		fmt.Fprintf(&s, "  Agent socket:            %s is REMOVED from group %s (processes already running keep it until logout;\n", c.Identity, e.Names.AgentGrp)
		fmt.Fprintf(&s, "                           the service rejects them by UID anyway as soon as it restarts with the new policy)\n")
	}
	fmt.Fprintf(&s, "  Unchanged:               %s, approvers, accounts, connections and credentials\n", e.Names.Worker)
	pl := &changePlan{identity: c.Identity, summary: s.String(), files: []planFile{{pathPolicy, pb}, {pathDirectAgents, rb}}}
	if inSock {
		pl.groupDel = c.Identity
	}
	return pl, nil
}

// stampDirect fija fecha y hash de la propuesta en la entrada recién registrada (solo en la escritura efectiva).
func (e *Env) stampDirect(data []byte, identity, sha string) ([]byte, error) {
	var r directRegistry
	if err := strictDecode(data, &r); err != nil {
		return nil, err
	}
	if a := r.find(identity); a != nil {
		a.RegisteredAt = e.Now().UTC().Format(time.RFC3339)
		a.ProposalSHA256 = sha
	}
	return directBytes(&r)
}

// applyGroupChange ejecuta (tras escribir y validar la configuración) el alta o la baja del grupo del socket y la verifica.
func (e *Env) applyGroupChange(pl *changePlan) error {
	grp := e.Names.AgentGrp
	gid, ok := gidOf(e, grp)
	if !ok {
		return fmt.Errorf("group %s does not exist", grp)
	}
	switch {
	case pl.groupAdd != "":
		if err := e.runCmd("usermod", "-aG", grp, pl.groupAdd); err != nil {
			return fmt.Errorf("the identity was registered but socket access could NOT be given (%v): repeat with «agent-access grant» or remove it with «change propose revoke-direct»", err)
		}
		if m, err := e.memberOf(pl.groupAdd, gid); err != nil || !(m.File || m.NSS) {
			return fmt.Errorf("could not verify that %s belongs to %s", pl.groupAdd, grp)
		}
		e.step("%s added to group %s: log out and in again (or reboot) so its processes get it", pl.groupAdd, grp)
	case pl.groupDel != "":
		if err := e.runCmd("gpasswd", "-d", pl.groupDel, grp); err != nil {
			return fmt.Errorf("the identity was removed from the policy but NOT from group %s (%v): the service rejects it by UID; remove the group by hand", grp, err)
		}
		if m, err := e.memberOf(pl.groupDel, gid); err == nil && (m.File || m.NSS) {
			return fmt.Errorf("%s is still in %s according to %s", pl.groupDel, grp, map[bool]string{true: "/etc/group", false: "NSS"}[m.File])
		}
		e.step("%s removed from group %s", pl.groupDel, grp)
	}
	return nil
}
