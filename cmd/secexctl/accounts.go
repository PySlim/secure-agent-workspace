package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

type accountAddOpts struct {
	Alias, ID, Name string
	KeyFile         string
	KeyStdin        io.Reader
	ReplaceKey      bool
	Apply           bool
	cfgOpts
}

func credNameFor(alias string) string { return "brevo_" + strings.ReplaceAll(alias, "-", "_") }

func nextID(c *catalog) string {
	used := map[string]bool{}
	for _, a := range c.Accounts {
		used[a.ID] = true
	}
	for i := 1; ; i++ {
		id := fmt.Sprintf("acct-%04d", i)
		if !used[id] {
			return id
		}
	}
}

// mutateConfig: respaldo → cambio → validación → (opcional) aplicar; ante error restaura.
func (e *Env) mutateConfig(op string, apply bool, change func() error) (err error) {
	if !e.installed() {
		return errors.New("Secure Executor is not installed: run «install» first")
	}
	b, err := e.createBackup(op, "", "")
	if err != nil {
		return fmt.Errorf("could not back up (nothing was changed): %w", err)
	}
	defer func() {
		if err != nil {
			err = e.failSafe(b, err)
		}
	}()
	if err = change(); err != nil {
		return err
	}
	if e.DryRun {
		return nil
	}
	cat, _, err := e.validateConfig()
	if err != nil {
		return fmt.Errorf("validation: %w", err)
	}
	if err = e.fp("after-config"); err != nil {
		return err
	}
	// los LoadCredential de la unidad se regeneran siempre desde el catálogo vigente
	extra, _ := e.legacyDropin(pathDropinDir + "/" + managedDropin) // conserva credenciales ajenas al catálogo
	extra = e.withoutRetired(extra)
	if err = e.writeAtomic(pathDropinDir+"/"+managedDropin, []byte(dropinText(e.credentialLines(cat, extra))), 0644); err != nil {
		return err
	}
	if !apply {
		e.logf("✓ configuration validated and written (backup %s). %s", b.M.ID, e.restartHint())
		return nil
	}
	if err = e.activate(true); err != nil {
		return err
	}
	e.logf("✓ applied and service healthy (backup %s)", b.M.ID)
	return nil
}

// accountAdd incorpora una cuenta SIN recompilar: credencial 0600 propia, catálogo, política,
// LoadCredential regenerado. Nunca sobrescribe una credencial existente sin copia.
func (e *Env) accountAdd(o accountAddOpts) error {
	key, err := readKey(o.KeyFile, o.KeyStdin)
	if err != nil {
		return err
	}
	return e.mutateConfig("account-add", o.Apply, func() error {
		cat, err := e.loadCatalog()
		if isNotExist(err) { // instalación inactiva: primera cuenta
			cat, err = &catalog{Version: 1}, nil
		}
		if err != nil {
			return err
		}
		pol, err := e.loadPolicy()
		if isNotExist(err) {
			pol = &policy{Version: 1}
			err = e.applyIdentities(pol, o.cfgOpts)
		}
		if err != nil {
			return err
		}
		if cat.find(o.Alias) != nil {
			return fmt.Errorf("alias %q already exists in the catalog", o.Alias)
		}
		id := o.ID
		if id == "" {
			id = nextID(cat)
		}
		cred := credNameFor(o.Alias)
		cat.Accounts = append(cat.Accounts, catAccount{ID: id, Alias: o.Alias, Name: o.Name, Enabled: true, Credential: cred})
		cb, err := catalogBytes(cat) // valida alias, id y credencial
		if err != nil {
			return err
		}
		ops := o.AgentOps
		if len(ops) == 0 {
			ops = defaultAgentOps
		}
		pol.grant(e.Names.Worker, o.Alias, ops)
		if !o.NoApprove {
			// aprobadores adicionales indicados (deben existir; nunca el UID del agente)
			for _, a := range o.Approvers {
				u, ok := e.user(a)
				if !ok {
					return fmt.Errorf("approver %q does not exist on the system", a)
				}
				if w, ok := e.user(e.Names.Worker); ok && w.UID == u.UID {
					return fmt.Errorf("approver %q has the same UID as the agent", a)
				}
				if err := pol.ensureIdentity(a, uint32(u.UID), "approver"); err != nil {
					return err
				}
				if err := e.ensureApproverAccess(a); err != nil {
					return err
				}
			}
			for _, ap := range approverNames(pol) {
				pol.grant(ap, o.Alias, []string{"operations.approve"})
			}
		}
		pb, err := policyBytes(pol, cat)
		if err != nil {
			return err
		}
		cp := credDir + "/" + cred
		if e.exists(cp) {
			if !o.ReplaceKey {
				return fmt.Errorf("credential %s already exists: it is not overwritten without --replace-key (a copy would be kept)", cp)
			}
			old, err := e.read(cp)
			if err != nil {
				return err
			}
			prev := fmt.Sprintf("%s.prev-%s", cp, e.Now().UTC().Format("20060102T150405Z"))
			if err = e.writeAtomic(prev, old, 0600); err != nil {
				return err
			}
			e.step("copy of the previous credential at %s", prev)
		}
		if err = e.writeAtomic(cp, []byte(key+"\n"), 0600); err != nil {
			return err
		}
		if err = e.writeAtomic(pathAccounts, cb, 0600); err != nil {
			return err
		}
		if err = e.writeAtomic(pathPolicy, pb, 0600); err != nil {
			return err
		}
		e.step("account %s (%s) added; credential %s (0600)", o.Alias, id, cp)
		return nil
	})
}

func (e *Env) accountSet(alias string, enabled, apply bool) error {
	return e.mutateConfig("account-set", apply, func() error {
		cat, err := e.loadCatalog()
		if err != nil {
			return err
		}
		a := cat.find(alias)
		if a == nil {
			return fmt.Errorf("account %q does not exist", alias)
		}
		a.Enabled = enabled
		cb, err := catalogBytes(cat)
		if err != nil {
			return err
		}
		e.step("account %s: enabled=%v (the credential is NOT deleted)", alias, enabled)
		return e.writeAtomic(pathAccounts, cb, 0600)
	})
}

func (e *Env) accountList() error {
	cat, err := e.loadCatalog()
	if err != nil {
		return err
	}
	for _, a := range cat.Accounts {
		p := credDir + "/" + a.Credential
		if !e.exists(p) && a.Credential == "brevo_api_key" && e.exists(pathV01Key) {
			p = pathV01Key
		}
		st := "ok"
		if err := e.checkSecretFile(p); err != nil {
			st = "PROBLEM: " + err.Error()
		}
		e.logf("%-20s id=%-12s enabled=%-5v credential=%s [%s]", a.Alias, a.ID, a.Enabled, p, st)
	}
	return nil
}

// withoutRetired quita de las líneas heredadas las credenciales que la operación en curso retira (e.RetireCreds).
func (e *Env) withoutRetired(lines []credLine) []credLine {
	if len(e.RetireCreds) == 0 {
		return lines
	}
	var out []credLine
	for _, l := range lines {
		if !contains(e.RetireCreds, l.Name) {
			out = append(out, l)
		}
	}
	return out
}
