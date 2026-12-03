package main

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"example.com/secure-executor/internal/auth"
)

// connection.remove (M1): removes ONE connection with the same change mechanism as enable/disable (canonical proposal →
// review → phrase → backup → atomic write → validation → audit). In one step it:
//
//   - drops the connection from the catalog,
//   - drops every connection grant on it (agents and approvers), so no dangling grant survives,
//   - stops loading its credentials in the unit drop-in,
//   - and, only after the new configuration is written and validated, deletes its secret material.
//
// The backup taken before the change keeps a 0600 copy of everything, so «rollback --backup» restores it.
// It refuses while the connection has database operations in flight (pending, executing or unreconciled
// indeterminate), because removing it would orphan them.

const kindRemove = "connection.remove"

// connMaterial lists the secret material a connection references: credential files and an optional wallet directory.
func connMaterial(refs []string, wallet string) (files []string, dirs []string) {
	for _, r := range refs {
		if r != "" {
			files = append(files, credDir+"/"+r)
		}
	}
	if wallet != "" {
		dirs = append(dirs, walletsDir+"/"+wallet)
	}
	sort.Strings(files)
	return files, dirs
}

func (e *Env) planRemove(c *changeProposal) (*changePlan, error) {
	conn, err := e.findConn(c.Alias)
	if err != nil {
		return nil, err
	}
	bl, err := e.dbBlockersFor(conn.ID)
	if err != nil {
		return nil, err
	}
	if len(bl) > 0 {
		var parts []string
		for _, b := range bl {
			parts = append(parts, fmt.Sprintf("%s [%s]: %s", b.ID, b.State, b.Why))
		}
		return nil, fmt.Errorf("cannot remove %s: it has database operations still open (nothing was changed):\n  %s",
			conn.Alias, strings.Join(parts, "\n  "))
	}

	// ---- catalog without the connection ----
	cf, err := e.loadConnsFile()
	if err != nil {
		return nil, err
	}
	idx, _, err := cf.aliasIndex()
	if err != nil {
		return nil, err
	}
	i, ok := idx[conn.Alias]
	if !ok {
		return nil, fmt.Errorf("connection %q does not exist", conn.Alias)
	}
	cf.Connections = append(cf.Connections[:i:i], cf.Connections[i+1:]...)
	pl := &changePlan{engine: conn.Engine, env: conn.Environment}
	if len(cf.Connections) == 0 {
		// An empty catalog is invalid; no catalog is the state of an executor without connections. Its drop-in line goes too,
		// or the unit would keep loading a file that no longer exists.
		pl.deleteConfig = []string{pathConns}
		pl.retire = append(pl.retire, "connections.json")
	} else {
		catBytes, cerr := cf.bytes()
		if cerr != nil {
			return nil, cerr
		}
		pl.files = []planFile{{pathConns, catBytes}}
	}

	// ---- policy without any grant on the connection ----
	pol, err := e.loadPolicy()
	if err != nil {
		return nil, err
	}
	grantsBefore := pol.grantsOf(conn.Alias)
	if pol.ConnectionGrants != nil {
		var keep []polConnGrant
		for _, g := range *pol.ConnectionGrants {
			if g.Connection == conn.Alias {
				pl.revoked = append(pl.revoked, g.Identity+":"+strings.Join(g.Operations, ","))
				continue
			}
			keep = append(keep, g)
		}
		if len(pl.revoked) > 0 {
			if keep == nil {
				keep = []polConnGrant{}
			}
			*pol.ConnectionGrants = keep
			cat, cerr := e.loadCatalog()
			if cerr != nil {
				return nil, cerr
			}
			nb, perr := policyBytes(pol, cat)
			if perr != nil {
				return nil, perr
			}
			pl.files = append(pl.files, planFile{pathPolicy, nb})
		}
	}

	// ---- secret material to retire (never shared with another connection or a Brevo account) ----
	users, pems, wallet, wpass := connRefs(*conn)
	refs := append(append(append([]string{}, users...), pems...), wpass)
	if err := e.materialUnshared(conn.Alias, append(append([]string{}, refs...), wallet)); err != nil {
		return nil, err
	}
	for _, r := range append(append([]string{}, refs...), wallet) {
		if r != "" {
			pl.retire = append(pl.retire, r)
		}
	}
	files, dirs := connMaterial(refs, wallet)
	pl.removeFiles, pl.removeDirs = files, dirs

	dest := conn.Database
	if conn.ServiceName != "" {
		dest = "service_name=" + conn.ServiceName
	} else if conn.SID != "" {
		dest = "sid=" + conn.SID
	}
	var s strings.Builder
	fmt.Fprintf(&s, "  Connection:              %s (%s)\n", conn.Alias, conn.ID)
	fmt.Fprintf(&s, "  Engine:                  %s\n", conn.Engine)
	fmt.Fprintf(&s, "  Project / environment:   %s / %s\n", conn.Project, conn.Environment)
	fmt.Fprintf(&s, "  Target:                  %s:%d %s\n", conn.Host, conn.Port, dest)
	fmt.Fprintf(&s, "  Current state:           enabled=%v\n", conn.Enabled)
	fmt.Fprintf(&s, "  Operations REVOKED:      %s\n", strings.Join(grantsBefore, " | "))
	fmt.Fprintf(&s, "  Material DELETED:        %s\n", strings.Join(append(append([]string{}, files...), dirs...), ", "))
	fmt.Fprintf(&s, "                           (after the new configuration is validated; the backup keeps a 0600 copy)\n")
	pl.summary = s.String()
	return pl, nil
}

// materialUnshared fails if any other connection or Brevo account references one of the names.
func (e *Env) materialUnshared(alias string, names []string) error {
	want := map[string]bool{}
	for _, n := range names {
		if n != "" {
			want[n] = true
		}
	}
	conns, err := e.loadConns()
	if err != nil {
		return err
	}
	for _, c := range conns.Connections {
		if c.Alias == alias {
			continue
		}
		users, pems, w, wp := connRefs(c)
		for _, r := range append(append(users, pems...), w, wp) {
			if want[r] {
				return fmt.Errorf("material %q is also used by connection %q: nothing is removed", r, c.Alias)
			}
		}
	}
	if cat, cerr := e.loadCatalog(); cerr == nil {
		for _, a := range cat.Accounts {
			if want[a.Credential] {
				return fmt.Errorf("material %q is also used by account %q: nothing is removed", a.Credential, a.Alias)
			}
		}
	}
	return nil
}

// removeMaterial deletes the retired files and wallet directories (regular files only; anything else is left and reported).
func (e *Env) removeMaterial(pl *changePlan) error {
	if err := e.fp("remove-material"); err != nil {
		return err
	}
	var problems []string
	for _, f := range pl.removeFiles {
		if err := e.removeRegular(f); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", f, err))
		}
	}
	for _, d := range pl.removeDirs {
		ents, err := os.ReadDir(e.P(d))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			problems = append(problems, fmt.Sprintf("%s: %v", d, err))
			continue
		}
		for _, x := range ents {
			if err := e.removeRegular(d + "/" + x.Name()); err != nil {
				problems = append(problems, fmt.Sprintf("%s/%s: %v", d, x.Name(), err))
			}
		}
		if err := e.remove(d); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", d, err))
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func (e *Env) removeRegular(sysPath string) error {
	fi, err := os.Lstat(e.P(sysPath))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not a regular file: left untouched")
	}
	return e.remove(sysPath)
}

// ---------- confirmation ----------

// confirmApply asks the operator to confirm a reviewed change. By default the operator types a phrase that carries the
// change kind, its target and the first 8 hex of the proposal hash. With --confirm yes-no (the container wrapper, where
// only a person on the host can reach this tool through «podman exec») a plain [s/N] answer is enough, except for the
// changes in escalation: those still require the phrase, so they cannot be confirmed by reflex.
func (e *Env) confirmApply(t terminal, phrase, escalation string) error {
	if e.ConfirmYesNo && escalation == "" {
		got, err := t.ReadLine("Apply this change? [y/N]: ")
		if err != nil {
			return cancelled("%v", err)
		}
		switch strings.ToLower(strings.TrimSpace(got)) {
		case "y", "yes", "s", "si", "sí":
			return nil
		}
		return cancelled("not confirmed: nothing was changed")
	}
	if e.ConfirmYesNo {
		t.Write("  This change " + escalation + ": the full phrase is required.\n")
	}
	got, err := t.ReadLine("To apply, type exactly «" + phrase + "» (anything else cancels): ")
	if err != nil {
		return cancelled("%v", err)
	}
	if strings.TrimSpace(got) != phrase {
		return cancelled("wrong confirmation: nothing was changed")
	}
	return nil
}

// changeEscalation says why a change keeps the typed phrase in yes-no mode ("" when it does not).
func changeEscalation(c *changeProposal, pl *changePlan) string {
	switch c.Kind {
	case kindRemove:
		return "removes a connection and deletes its credentials"
	case kindRegisterDirect:
		return "registers an agent without isolation"
	case kindGrants:
		if hasOp(pl.granted, auth.OpPGAuto) || hasOp(pl.granted, auth.OpPGMigrateAuto) {
			return "grants execution WITHOUT human approval"
		}
	}
	return ""
}

// origin describes, for a review, who reached this tool. In a container only the host user reaches it, through
// «podman exec»; on a native install the sudo context is shown (it is context, not proof of a human).
func (e *Env) origin() string {
	if e.Context == "container" {
		return "podman exec from the host (only the host user reaches this container)"
	}
	su := e.SudoUID
	if su == "" {
		su = "(absent)"
	}
	return fmt.Sprintf("SUDO_UID=%s SUDO_USER=%s  (context: NOT proof that a human is present)", su, clean(os.Getenv("SUDO_USER"), 64))
}

// restartHint says how a written configuration takes effect when this run did not restart the service.
func (e *Env) restartHint() string {
	if e.Context == "container" {
		return "Takes effect when the executor restarts: ws does it at the end of its commands; if you used «ws ctl», run «ws restart»"
	}
	return "The service was NOT touched: apply with «systemctl daemon-reload && systemctl restart secure-executor» or repeat with --apply"
}
