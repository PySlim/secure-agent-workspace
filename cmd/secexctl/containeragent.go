package main

import (
	"errors"
	"fmt"
	"strings"

	"example.com/secure-executor/internal/auth"
)

// identity.register-container / identity.revoke-container (M2): agent identities of per-project workspace containers.
//
// In container mode the executor identifies a caller by the uid SO_PEERCRED reports, which is the uid inside the
// shared user-namespace mapping of the containers. Each project's workspace runs its agent with its own uid (1001,
// 1002, …) and no capabilities, so the agent cannot change it: one identity per project, each with grants only on its
// project's connections. These identities are not host users, so the checks of the direct mode (existing person
// account, group membership) do not apply; they are only allowed with --context container.
//
// Registering grants nothing (default deny); revoking removes the identity and every grant it holds, and is refused
// while it has database or Brevo operations in flight.

const (
	kindRegisterContainer = "identity.register-container"
	kindRevokeContainer   = "identity.revoke-container"

	minContainerUID = 1000
	maxContainerUID = 59999
)

func (e *Env) requireContainerContext(kind string) error {
	if e.Context != "container" {
		return fmt.Errorf("%s is only used with a container executor (--context container); on the host use register-direct/revoke-direct", kind)
	}
	return nil
}

func (e *Env) planRegisterContainer(c *changeProposal) (*changePlan, error) {
	if err := e.requireContainerContext(c.Kind); err != nil {
		return nil, err
	}
	uid := *c.UID
	if uid < minContainerUID || uid > maxContainerUID {
		return nil, fmt.Errorf("uid %d outside the container agent range (%d-%d)", uid, minContainerUID, maxContainerUID)
	}
	if u, ok := e.user(e.Names.Svc); ok && uint32(u.UID) == uid {
		return nil, fmt.Errorf("uid %d is the service user's (%s): it cannot be an agent", uid, e.Names.Svc)
	}
	pol, err := e.loadPolicy()
	if err != nil {
		return nil, err
	}
	if pol.Version != 2 {
		return nil, fmt.Errorf("the policy is v%d: per-project identities need v2 (migrate with «change propose migrate-v2»)", pol.Version)
	}
	for _, i := range pol.Identities {
		if i.Name == c.Identity || i.UID == uid {
			return nil, fmt.Errorf("the policy already contains %q (uid %d, role %s): not registered again", i.Name, i.UID, i.Role)
		}
	}
	if err := pol.ensureIdentity(c.Identity, uid, auth.RoleAgent); err != nil {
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
	var s strings.Builder
	fmt.Fprintf(&s, "  Identity:                %s (uid %d in the containers, role agent)\n", c.Identity, uid)
	fmt.Fprintf(&s, "  Mode:                    project workspace in a container (no capabilities: it cannot change uid)\n")
	fmt.Fprintf(&s, "  Operations:              NONE (denied by default; granted separately, connection by connection)\n")
	return &changePlan{identity: c.Identity, summary: s.String(), files: []planFile{{pathPolicy, pb}}}, nil
}

func (e *Env) planRevokeContainer(c *changeProposal) (*changePlan, error) {
	if err := e.requireContainerContext(c.Kind); err != nil {
		return nil, err
	}
	pol, err := e.loadPolicy()
	if err != nil {
		return nil, err
	}
	var ident *polIdentity
	for i := range pol.Identities {
		if pol.Identities[i].Name == c.Identity {
			ident = &pol.Identities[i]
		}
	}
	if ident == nil {
		return nil, fmt.Errorf("identity %q is not in the policy", c.Identity)
	}
	if ident.Role != auth.RoleAgent {
		return nil, fmt.Errorf("%q has role %s: only agents are revoked here", c.Identity, ident.Role)
	}
	if reg, err := e.loadDirect(); err == nil && reg.find(c.Identity) != nil {
		return nil, fmt.Errorf("%q is a direct-mode identity: revoke it with revoke-direct", c.Identity)
	}
	uid := ident.UID
	live, err := e.liveOpsOf(uid)
	if err != nil {
		return nil, err
	}
	if len(live) > 0 {
		return nil, fmt.Errorf("%s has live operations: %s. Cancel, reject, let them expire or reconcile them before revoking the identity", c.Identity, strings.Join(live, ", "))
	}
	droppedAcc, droppedConn, approvalsGone := pol.dropIdentity(c.Identity)
	cat, err := e.loadCatalog()
	if err != nil {
		return nil, err
	}
	pb, err := policyBytes(pol, cat)
	if err != nil {
		return nil, err
	}
	none := func(l []string) string {
		if len(l) == 0 {
			return "(none)"
		}
		return strings.Join(l, " | ")
	}
	var s strings.Builder
	fmt.Fprintf(&s, "  Identity:                %s (uid %d, project workspace)\n", c.Identity, uid)
	fmt.Fprintf(&s, "  REMOVED from the policy with all its operations:\n")
	fmt.Fprintf(&s, "    Brevo accounts:        %s\n", none(droppedAcc))
	fmt.Fprintf(&s, "    connections:           %s\n", none(droppedConn))
	if len(approvalsGone) > 0 {
		fmt.Fprintf(&s, "  Also removed: approval of connections nobody can write any more: %s\n", strings.Join(approvalsGone, ", "))
	}
	fmt.Fprintf(&s, "  Unchanged:               other identities, approvers, accounts, connections and credentials\n")
	return &changePlan{identity: c.Identity, revoked: droppedConn, summary: s.String(), files: []planFile{{pathPolicy, pb}}}, nil
}

// dropIdentity removes an identity with all its account and connection grants, and the approvals of connections
// nobody can write any more. It returns what was removed, for the review.
func (p *policy) dropIdentity(name string) (droppedAcc, droppedConn, approvalsGone []string) {
	var keepIDs []polIdentity
	for _, i := range p.Identities {
		if i.Name != name {
			keepIDs = append(keepIDs, i)
		}
	}
	var keepG []polGrant
	for _, g := range p.Grants {
		if g.Identity == name {
			droppedAcc = append(droppedAcc, fmt.Sprintf("%s: %s", g.Account, strings.Join(g.Operations, ", ")))
			continue
		}
		keepG = append(keepG, g)
	}
	if p.ConnectionGrants != nil {
		var conns []string
		for _, g := range *p.ConnectionGrants {
			if g.Identity == name {
				droppedConn = append(droppedConn, fmt.Sprintf("%s: %s", g.Connection, strings.Join(g.Operations, ", ")))
				conns = append(conns, g.Connection)
			}
		}
		for _, cn := range conns {
			p.connRevoke(name, cn, allConnOps(p, name, cn))
		}
		for _, cn := range conns {
			for _, a := range p.dropApprovals(cn) {
				approvalsGone = append(approvalsGone, a+"@"+cn)
			}
		}
	}
	p.Identities, p.Grants = keepIDs, keepG
	return
}

func allConnOps(p *policy, identity, conn string) []string {
	if p.ConnectionGrants == nil {
		return nil
	}
	for _, g := range *p.ConnectionGrants {
		if g.Identity == identity && g.Connection == conn {
			return append([]string{}, g.Operations...)
		}
	}
	return nil
}

var errNoUID = errors.New("pass --uid (the agent's uid inside the containers)")
