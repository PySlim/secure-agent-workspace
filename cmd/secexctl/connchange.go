package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
)

// ADM-003: el MISMO mecanismo interactivo de ADM-002 (propuesta canónica con SHA-256 → revisión en /dev/tty → frase con hash →
// escritura atómica con respaldo → auditoría) para los cambios que no llevan secretos:
//
//	policy.migrate-v2     política v1 → v2 sin conceder nada
//	grants.update         conceder o revocar operaciones de UNA identidad agente sobre UNA conexión
//	connection.enable     habilitar una conexión (nunca producción)
//	connection.disable    deshabilitar una conexión
//	connection.remove     eliminar una conexión con sus permisos y su material (connremove.go)
//	identity.register-direct  registrar un usuario EXISTENTE como agente en modo directo, sin permisos (SECEX-IDENTITY-001)
//	identity.revoke-direct    retirar una identidad de modo directo con todos sus permisos
//
// grants.update admite también cuentas Brevo (list, get, create, update): mismo mecanismo, misma denegación por defecto.
//
// Preparar (change propose) no requiere root ni lee nada protegido; aplicar (change apply) exige root efectivo y terminal real.
// La frase de confirmación lleva el tipo, el objetivo y los 8 primeros hex del hash: no sirve para otra operación.
// LÍMITE (R1): ni el TTY ni la frase demuestran que haya un humano; no sustituyen el aislamiento del agente.

const (
	changeFormat = "secure-executor/change-proposal"

	kindMigrate = "policy.migrate-v2"
	kindGrants  = "grants.update"
	kindEnable  = "connection.enable"
	kindDisable = "connection.disable"
)

// friendlyOps: operaciones concedibles a un agente. «operations.approve» NO figura: el agente nunca aprueba.
// test…change aplican a conexiones; list…update a cuentas Brevo (el plan rechaza la combinación que no corresponda).
var friendlyOps = map[string]bool{"test": true, "schemas": true, "tables": true, "columns": true, "query": true, "change": true, "auto": true, "migrate": true, "migrate-auto": true, "call": true, "terraform": true,
	"folders": true, "search": true, // mail (and get)
	"list": true, "get": true, "create": true, "update": true}

// identRe: la misma regla de nombres que la política (auth): minúsculas, dígitos y guion.
var identRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

type changeProposal struct {
	SchemaVersion int      `json:"schema_version"`
	Kind          string   `json:"kind"`
	Alias         string   `json:"alias,omitempty"`
	Identity      string   `json:"identity,omitempty"`
	Grant         []string `json:"grant,omitempty"`
	Revoke        []string `json:"revoke,omitempty"`
	// Solo identity.register-direct (campos nuevos al final y omitempty: las propuestas previas siguen siendo canónicas).
	UID               *uint32 `json:"uid,omitempty"`
	AcceptNoIsolation bool    `json:"accept_no_isolation,omitempty"`
}

func (c *changeProposal) target() string {
	switch c.Kind {
	case kindRegisterDirect, kindRevokeDirect, kindRegisterContainer, kindRevokeContainer:
		return c.Identity
	}
	if c.Alias == "" {
		return "-"
	}
	return c.Alias
}

func validOps(ops []string) error {
	if len(ops) > len(friendlyOps) {
		return errors.New("demasiadas operaciones")
	}
	seen := map[string]bool{}
	for _, o := range ops {
		if !friendlyOps[o] {
			return fmt.Errorf("operation %q not supported (connections: test, schemas, tables, columns, query, change, auto, migrate, migrate-auto; aws: call, change, auto, terraform; mail: folders, search, get; Brevo accounts: list, get, create, update)", o)
		}
		if seen[o] {
			return fmt.Errorf("operation %q repeated", o)
		}
		seen[o] = true
	}
	return nil
}

func (c *changeProposal) validate() error {
	if c.SchemaVersion != proposalSchema {
		return fmt.Errorf("schema_version %d not supported (this version understands %d)", c.SchemaVersion, proposalSchema)
	}
	if c.Kind != kindRegisterDirect && c.AcceptNoIsolation {
		return errors.New("accept_no_isolation is only accepted in identity.register-direct")
	}
	if c.Kind != kindRegisterDirect && c.Kind != kindRegisterContainer && c.UID != nil {
		return errors.New("uid is only accepted in identity.register-direct and identity.register-container")
	}
	switch c.Kind {
	case kindRegisterContainer, kindRevokeContainer:
		if c.Alias != "" || len(c.Grant) > 0 || len(c.Revoke) > 0 {
			return errors.New("identity commands take no alias or operations (operations are granted separately, with grant)")
		}
		if !identRe.MatchString(c.Identity) {
			return fmt.Errorf("invalid identity %q (%s)", c.Identity, identRe.String())
		}
		if c.Kind == kindRegisterContainer && c.UID == nil {
			return errNoUID
		}
	case kindRegisterDirect, kindRevokeDirect:
		if c.Alias != "" || len(c.Grant) > 0 || len(c.Revoke) > 0 {
			return errors.New("identity commands take no alias or operations (operations are granted separately, with grant)")
		}
		if !identRe.MatchString(c.Identity) {
			return fmt.Errorf("invalid identity %q (%s)", c.Identity, identRe.String())
		}
		if c.Kind == kindRegisterDirect {
			if c.UID == nil {
				return errors.New("pass --uid (the user's real UID; it is checked against the system when applied)")
			}
			if !c.AcceptNoIsolation {
				return errors.New("direct mode does NOT isolate the agent: pass --accept-no-isolation to accept that risk explicitly")
			}
		}
	case kindMigrate:
		if c.Alias != "" || c.Identity != "" || len(c.Grant) > 0 || len(c.Revoke) > 0 {
			return errors.New("policy.migrate-v2 takes no alias, identity or operations")
		}
	case kindEnable, kindDisable, kindRemove:
		if c.Identity != "" || len(c.Grant) > 0 || len(c.Revoke) > 0 {
			return errors.New("enable/disable/remove solo admiten alias")
		}
		if err := config.ValidateAlias(c.Alias); err != nil {
			return err
		}
	case kindGrants:
		if err := config.ValidateAlias(c.Alias); err != nil {
			return err
		}
		if !okText(c.Identity, 64) || c.Identity == "" {
			return errors.New("identity: invalid name")
		}
		if (len(c.Grant) > 0) == (len(c.Revoke) > 0) {
			return errors.New("pass EXACTLY one of --grant or --revoke (a proposal does not mix granting and revoking)")
		}
		if err := validOps(c.Grant); err != nil {
			return err
		}
		if err := validOps(c.Revoke); err != nil {
			return err
		}
	default:
		return fmt.Errorf("kind %q desconocido", c.Kind)
	}
	return nil
}

func (c *changeProposal) canonical() ([]byte, error) { return json.Marshal(c) }

func encodeChange(c *changeProposal) ([]byte, string, error) {
	if err := c.validate(); err != nil {
		return nil, "", err
	}
	canon, err := c.canonical()
	if err != nil {
		return nil, "", err
	}
	f, sha := writeEnvelope(changeFormat, canon)
	return f, sha, nil
}

func parseChange(b []byte) (*changeProposal, string, error) {
	raw, sha, err := openEnvelope(b, changeFormat)
	if err != nil {
		return nil, "", err
	}
	var c changeProposal
	if err := decodeCanonical(raw, &c); err != nil {
		return nil, "", err
	}
	if err := c.validate(); err != nil {
		return nil, "", err
	}
	return &c, sha, nil
}

// writeNewFile crea un archivo NUEVO (0600): no sobrescribe ni sigue enlaces.
func writeNewFile(out string, data []byte) error {
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("%s already exists: not overwritten (choose another name or remove it yourself)", filepath.Base(out))
		}
		return fmt.Errorf("cannot create %s: %w", filepath.Base(out), unwrapPath(err))
	}
	if _, err = f.Write(data); err == nil {
		err = f.Close()
	} else {
		f.Close()
	}
	if err != nil {
		_ = os.Remove(out)
	}
	return err
}

// changePropose genera la propuesta (sin root, sin secretos, sin leer nada protegido).
func (e *Env) changePropose(c *changeProposal, out string) error {
	c.SchemaVersion = proposalSchema
	file, sha, err := encodeChange(c)
	if err != nil {
		return err
	}
	if out == "" {
		return errors.New("pass --out FILE (a proposal is never printed or silently overwritten)")
	}
	if e.DryRun {
		e.logf("DRY: would write proposal %s (sha256 %s)", filepath.Base(out), sha)
		return nil
	}
	if err = writeNewFile(out, file); err != nil {
		return err
	}
	e.logf("✓ proposal %s written to %s (no secrets)", c.Kind, out)
	e.logf("  sha256: %s", sha)
	e.logf("  Review and apply it as root in YOUR terminal:  secure-executor-ctl change apply --proposal %s", out)
	e.logf("  You will be asked to type:  %s", changePhrase(c, sha))
	return nil
}

// ---------- planes (cálculo puro sobre el estado vigente; nada se escribe) ----------

type planFile struct {
	path string
	data []byte
}

type changePlan struct {
	summary  string
	noop     bool
	files    []planFile
	engine   string
	env      string
	granted  []string
	revoked  []string
	identity string
	// alta/baja del grupo del socket del agente (modo directo): se ejecuta DESPUÉS de escribir y validar la configuración.
	groupAdd, groupDel string
	// connection.remove: credential names the drop-in must stop loading, and material deleted after validation.
	retire                  []string
	removeFiles, removeDirs []string
	deleteConfig            []string // configuration files deleted inside the change, before validation
}

func (p *changePlan) fingerprint() string {
	h := sha256.New()
	for _, f := range p.files {
		fmt.Fprintf(h, "%s\x00%d\x00", f.path, len(f.data))
		h.Write(f.data)
	}
	for _, r := range append(append(append(append([]string{}, p.retire...), p.removeFiles...), p.removeDirs...), p.deleteConfig...) {
		fmt.Fprintf(h, "rm\x00%s\x00", r)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (e *Env) planChange(c *changeProposal) (*changePlan, error) {
	if !e.installed() {
		return nil, errors.New("Secure Executor is not installed: run «install» first")
	}
	switch c.Kind {
	case kindMigrate:
		return e.planMigrate()
	case kindGrants:
		return e.planGrants(c)
	case kindRegisterDirect:
		return e.planRegisterDirect(c)
	case kindRevokeDirect:
		return e.planRevokeDirect(c)
	case kindRegisterContainer:
		return e.planRegisterContainer(c)
	case kindRevokeContainer:
		return e.planRevokeContainer(c)
	case kindRemove:
		return e.planRemove(c)
	default:
		return e.planEnable(c)
	}
}

// topLevel: claves de primer nivel de un documento JSON, con sus bytes compactos.
func topLevel(b []byte) (map[string]string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, v := range raw {
		var buf bytes.Buffer
		if err := json.Compact(&buf, v); err != nil {
			return nil, err
		}
		out[k] = buf.String()
	}
	return out, nil
}

// policyMigrationPreserves: el resultado difiere del original SOLO en «version» y en la clave nueva «connection_grants».
func policyMigrationPreserves(oldB, newB []byte) error {
	o, err := topLevel(oldB)
	if err != nil {
		return err
	}
	n, err := topLevel(newB)
	if err != nil {
		return err
	}
	for k, v := range o {
		if k == "version" {
			continue
		}
		if n[k] != v {
			return fmt.Errorf("the migration would alter field %q (no field may be lost or changed)", k)
		}
	}
	for k := range n {
		if _, ok := o[k]; !ok && k != "connection_grants" {
			return fmt.Errorf("the migration would add field %q", k)
		}
	}
	if n["connection_grants"] != "[]" {
		return errors.New("the migration must not grant operations (connection_grants must stay empty)")
	}
	if n["version"] != "2" {
		return errors.New("the resulting version is not 2")
	}
	return nil
}

func (e *Env) planMigrate() (*changePlan, error) {
	ok, err := fileSupportsV2(e.P(pathExec))
	if err != nil {
		return nil, fmt.Errorf("cannot check the installed executable: %w", err)
	}
	if !ok {
		return nil, errors.New("the installed executable does not understand policy v2 (it is v0.2): run «upgrade» with the v0.3 binaries first; nothing was changed")
	}
	oldB, err := e.read(pathPolicy)
	if err != nil {
		return nil, err
	}
	pol, err := e.loadPolicy()
	if err != nil {
		return nil, err
	}
	switch pol.Version {
	case 2:
		return &changePlan{noop: true, summary: "The policy is already v2: nothing to migrate (nothing is changed and the service is not restarted)."}, nil
	case 1:
	default:
		return nil, fmt.Errorf("policy version %d not supported (only v1 → v2 is migrated; never downgraded)", pol.Version)
	}
	if pol.ConnectionGrants != nil {
		return nil, errors.New("a v1 policy should not contain connection_grants: not migrated")
	}
	nIdent, nGrants := len(pol.Identities), len(pol.Grants)
	pol.Version = 2
	pol.ConnectionGrants = &[]polConnGrant{}
	cat, err := e.loadCatalog()
	if err != nil {
		return nil, err
	}
	nb, err := policyBytes(pol, cat)
	if err != nil {
		return nil, err
	}
	if err = policyMigrationPreserves(oldB, nb); err != nil {
		return nil, err
	}
	var s strings.Builder
	fmt.Fprintf(&s, "  Change:                  policy v1 → v2\n")
	fmt.Fprintf(&s, "  Identities:              %d (identical)\n", nIdent)
	fmt.Fprintf(&s, "  Account operations:      %d (identical)\n", nGrants)
	fmt.Fprintf(&s, "  connection_grants:       [] (empty: NO new operations)\n")
	fmt.Fprintf(&s, "  Other fields:            kept unchanged\n")
	fmt.Fprintf(&s, "  Connections:             none is enabled\n")
	return &changePlan{summary: s.String(), files: []planFile{{pathPolicy, nb}}}, nil
}

func (p *policy) connGrantsJSON() string {
	if p.ConnectionGrants == nil {
		return "null"
	}
	b, _ := json.Marshal(*p.ConnectionGrants)
	return string(b)
}

// connRevoke retira operaciones; devuelve las que realmente había.
func (p *policy) connRevoke(identity, conn string, ops []string) []string {
	if p.ConnectionGrants == nil {
		return nil
	}
	drop := map[string]bool{}
	for _, o := range ops {
		drop[o] = true
	}
	var removed []string
	var keep []polConnGrant
	for _, g := range *p.ConnectionGrants {
		if g.Identity == identity && g.Connection == conn {
			var rest []string
			for _, o := range g.Operations {
				if drop[o] {
					removed = append(removed, o)
				} else {
					rest = append(rest, o)
				}
			}
			if len(rest) > 0 {
				g.Operations = rest
				keep = append(keep, g)
			}
			continue
		}
		keep = append(keep, g)
	}
	if keep == nil {
		keep = []polConnGrant{}
	}
	*p.ConnectionGrants = keep
	return removed
}

// dropApprovals retira la aprobación de la conexión cuando ya nadie conserva operaciones de escritura sobre ella.
func (p *policy) dropApprovals(conn string) []string {
	if p.ConnectionGrants == nil {
		return nil
	}
	for _, g := range *p.ConnectionGrants {
		if g.Connection == conn {
			for _, o := range g.Operations {
				if auth.IsConnWriteOp(o) {
					return nil
				}
			}
		}
	}
	var gone []string
	for _, a := range approverNames(p) {
		if r := p.connRevoke(a, conn, []string{auth.OpApprove}); len(r) > 0 {
			gone = append(gone, a)
		}
	}
	return gone
}

func (p *policy) grantsOf(conn string) []string {
	var out []string
	if p.ConnectionGrants != nil {
		for _, g := range *p.ConnectionGrants {
			if g.Connection == conn {
				out = append(out, fmt.Sprintf("%s: %s", g.Identity, strings.Join(g.Operations, ", ")))
			}
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return []string{"(none: denied by default)"}
	}
	return out
}

func (e *Env) findConn(alias string) (*connections.Connection, error) {
	conns, err := e.loadConns()
	if err != nil {
		if isNotExist(err) {
			return nil, errors.New("there is no connection catalog")
		}
		return nil, err
	}
	for i := range conns.Connections {
		if conns.Connections[i].Alias == alias {
			return &conns.Connections[i], nil
		}
	}
	return nil, fmt.Errorf("connection %q does not exist", alias)
}

func (e *Env) planGrants(c *changeProposal) (*changePlan, error) {
	conn, err := e.findConn(c.Alias)
	if err != nil {
		if cat, cerr := e.loadCatalog(); cerr == nil && cat.find(c.Alias) != nil {
			return e.planAccountGrants(c, cat)
		}
		return nil, err
	}
	pol, err := e.loadPolicy()
	if err != nil {
		return nil, err
	}
	if pol.Version != 2 {
		return nil, fmt.Errorf("the current policy is v%d: granting or revoking connection operations needs v2 (migrate first with «change propose migrate-v2»); nothing was changed", pol.Version)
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
		return nil, fmt.Errorf("identity %q is not an agent (role %s): only agent operations are managed here; the approver gets no operations this way", c.Identity, ident.Role)
	}
	before := pol.connGrantsJSON()
	names := c.Grant
	if len(c.Revoke) > 0 {
		names = c.Revoke
	}
	var ops []string
	if len(c.Grant) > 0 {
		if conn.Environment == connections.EnvProd {
			return nil, errors.New("production blocked: no operations are granted on production connections until the agent is effectively isolated (D2)")
		}
		if ops, err = grantOps(conn.Engine, names, conn.CanWrite(), conn.Environment); err != nil {
			return nil, err
		}
	} else if ops, err = grantOps(conn.Engine, names, true, connections.EnvDev); err != nil {
		return nil, err
	}
	// la aprobación automática solo tiene sentido junto a su operación de preparar: concederla la exige (ya concedida o en
	// esta misma propuesta) y revocar la de preparar retira también la automática.
	for _, a := range []struct{ auto, prep, autoName, prepName string }{
		{auth.OpPGAuto, auth.OpPGChange, "auto", "change"}, {auth.OpPGMigrateAuto, auth.OpPGMigrate, "migrate-auto", "migrate"}} {
		if len(c.Grant) > 0 && hasOp(ops, a.auto) && !hasOp(ops, a.prep) && !pol.hasConnOp(ident.Name, conn.Alias, a.prep) {
			return nil, fmt.Errorf("%s requires %s: grant «%s» too in the same proposal", a.autoName, a.prepName, a.prepName)
		}
		if len(c.Revoke) > 0 && hasOp(ops, a.prep) && !hasOp(ops, a.auto) {
			ops = append(ops, a.auto)
		}
	}
	var extra []string
	if len(c.Grant) > 0 {
		pol.connGrant(ident.Name, conn.Alias, ops)
		for _, o := range ops {
			if auth.IsConnWriteOp(o) { // la escritura necesita un aprobador con permiso sobre ESTA conexión: se muestra explícitamente
				for _, ap := range approverNames(pol) {
					pol.connGrant(ap, conn.Alias, []string{auth.OpApprove})
					extra = append(extra, ap)
				}
				break
			}
		}
	} else {
		removed := pol.connRevoke(ident.Name, conn.Alias, ops)
		ops = removed
		extra = pol.dropApprovals(conn.Alias)
	}
	pl := &changePlan{engine: conn.Engine, env: conn.Environment, identity: ident.Name}
	if len(c.Grant) > 0 {
		pl.granted = ops
	} else {
		pl.revoked = ops
	}
	var s strings.Builder
	fmt.Fprintf(&s, "  Connection:              %s (%s, %s/%s, %s:%d)\n", conn.Alias, conn.Engine, conn.Project, conn.Environment, conn.Host, conn.Port)
	fmt.Fprintf(&s, "  Identity (agent):        %s\n", ident.Name)
	cur, _ := e.loadPolicy()
	fmt.Fprintf(&s, "  Operations BEFORE:       %s\n", strings.Join(cur.grantsOf(conn.Alias), " | "))
	if before == pol.connGrantsJSON() {
		pl.noop = true
		fmt.Fprintf(&s, "  Result:                  no change (already so): nothing is changed and the service is not restarted\n")
		pl.summary = s.String()
		return pl, nil
	}
	if len(c.Grant) > 0 {
		fmt.Fprintf(&s, "  GRANTED:                 %s\n", strings.Join(ops, ", "))
	} else {
		fmt.Fprintf(&s, "  REVOKED:                 %s\n", strings.Join(ops, ", "))
	}
	if len(extra) > 0 {
		verb := "Also granted"
		if len(c.Revoke) > 0 {
			verb = "Also revoked"
		}
		fmt.Fprintf(&s, "  %s:%s approval (operations.approve) for %s on this connection\n", verb, strings.Repeat(" ", 12), strings.Join(extra, ", "))
	}
	fmt.Fprintf(&s, "  Operations AFTER:        %s\n", strings.Join(pol.grantsOf(conn.Alias), " | "))
	if len(c.Grant) > 0 && hasOp(ops, auth.OpPGAuto) {
		fmt.Fprintf(&s, "  WARNING:                 writes that %s prepares on %s (%s) will RUN AT ONCE, WITHOUT HUMAN APPROVAL.\n", ident.Name, conn.Alias, conn.Environment)
		fmt.Fprintf(&s, "                           Still enforced: no free SQL or DDL, exact expected_rows (≤ %d), audit; never in production\n", conn.Limits.MaxRowsChanged)
	}
	if len(c.Grant) > 0 && hasOp(ops, auth.OpPGMigrate) {
		fmt.Fprintf(&s, "  MIGRATIONS:              %s may prepare SQL scripts with DDL that run with the write credential (%s) in one transaction\n", ident.Name, conn.Write.User)
	}
	if len(c.Grant) > 0 && hasOp(ops, auth.OpPGMigrateAuto) {
		fmt.Fprintf(&s, "  WARNING:                 MIGRATIONS that %s prepares on %s (%s) will RUN AT ONCE, WITHOUT HUMAN APPROVAL.\n", ident.Name, conn.Alias, conn.Environment)
		fmt.Fprintf(&s, "                           An agent mistake can alter or drop tables in this database. The real limit is what role %s can do\n", conn.Write.User)
	}
	fmt.Fprintf(&s, "  The agent never gets operations.approve or administrative operations\n")
	cat, err := e.loadCatalog()
	if err != nil {
		return nil, err
	}
	nb, err := policyBytes(pol, cat)
	if err != nil {
		return nil, err
	}
	pl.summary = s.String()
	pl.files = []planFile{{pathPolicy, nb}}
	return pl, nil
}

func hasOp(ops []string, op string) bool {
	for _, o := range ops {
		if o == op {
			return true
		}
	}
	return false
}

// hasConnOp: ¿tiene ya la identidad esa operación sobre la conexión en esta política?
func (p *policy) hasConnOp(identity, conn, op string) bool {
	if p.ConnectionGrants == nil {
		return false
	}
	for _, g := range *p.ConnectionGrants {
		if g.Identity == identity && g.Connection == conn {
			return hasOp(g.Operations, op)
		}
	}
	return false
}

// brevoOps traduce los nombres cortos a operaciones de cuenta Brevo; rechaza los de conexiones.
func brevoOps(names []string) ([]string, error) {
	m := map[string]string{"list": auth.OpList, "get": auth.OpGet, "create": auth.OpCreate, "update": auth.OpUpdate}
	var out []string
	for _, n := range names {
		full, ok := m[n]
		if !ok {
			return nil, fmt.Errorf("operation %q does not apply to a Brevo account (list, get, create, update)", n)
		}
		out = append(out, full)
	}
	return out, nil
}

// planAccountGrants: conceder/revocar operaciones de UNA identidad agente sobre UNA cuenta Brevo (mismo flujo que conexiones).
// create/update solo PREPARAN (la ejecución exige aprobación): al concederlas se asegura que los aprobadores tengan
// operations.approve sobre esa cuenta, y se muestra. El agente nunca recibe operations.approve.
func (e *Env) planAccountGrants(c *changeProposal, cat *catalog) (*changePlan, error) {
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
		return nil, fmt.Errorf("identity %q is not an agent (role %s): the approver gets no operations this way", c.Identity, ident.Role)
	}
	names := c.Grant
	if len(c.Revoke) > 0 {
		names = c.Revoke
	}
	ops, err := brevoOps(names)
	if err != nil {
		return nil, err
	}
	acc := cat.find(c.Alias)
	grantsOf := func(p *policy) string {
		var out []string
		for _, g := range p.Grants {
			if g.Account == c.Alias {
				out = append(out, fmt.Sprintf("%s: %s", g.Identity, strings.Join(g.Operations, ", ")))
			}
		}
		sort.Strings(out)
		if len(out) == 0 {
			return "(none: denied by default)"
		}
		return strings.Join(out, " | ")
	}
	beforeTxt := grantsOf(pol)
	before, _ := json.Marshal(pol.Grants)
	var extra, changed []string
	if len(c.Grant) > 0 {
		have := map[string]bool{}
		for _, g := range pol.Grants {
			if g.Identity == ident.Name && g.Account == c.Alias {
				for _, o := range g.Operations {
					have[o] = true
				}
			}
		}
		for _, o := range ops {
			if !have[o] {
				changed = append(changed, o)
			}
		}
		pol.grant(ident.Name, c.Alias, ops)
		for _, o := range ops {
			if o == auth.OpCreate || o == auth.OpUpdate {
				for _, ap := range approverNames(pol) {
					has := false
					for _, g := range pol.Grants {
						if g.Identity == ap && g.Account == c.Alias {
							has = contains(g.Operations, auth.OpApprove)
						}
					}
					if !has {
						pol.grant(ap, c.Alias, []string{auth.OpApprove})
						extra = append(extra, ap)
					}
				}
				break
			}
		}
	} else {
		drop := map[string]bool{}
		for _, o := range ops {
			drop[o] = true
		}
		var keep []polGrant
		for _, g := range pol.Grants {
			if g.Identity == ident.Name && g.Account == c.Alias {
				var rest []string
				for _, o := range g.Operations {
					if drop[o] {
						changed = append(changed, o)
					} else {
						rest = append(rest, o)
					}
				}
				if len(rest) > 0 {
					g.Operations = rest
					keep = append(keep, g)
				}
				continue
			}
			keep = append(keep, g)
		}
		pol.Grants = keep
	}
	pl := &changePlan{identity: ident.Name}
	var s strings.Builder
	fmt.Fprintf(&s, "  Brevo account:           %s (%s, enabled=%v)\n", acc.Alias, acc.ID, acc.Enabled)
	fmt.Fprintf(&s, "  Identity (agent):        %s\n", ident.Name)
	fmt.Fprintf(&s, "  Operations BEFORE:       %s\n", beforeTxt)
	if after, _ := json.Marshal(pol.Grants); bytes.Equal(before, after) {
		pl.noop = true
		fmt.Fprintf(&s, "  Result:                  no change (already so): nothing is changed and the service is not restarted\n")
		pl.summary = s.String()
		return pl, nil
	}
	if len(c.Grant) > 0 {
		pl.granted = changed
		fmt.Fprintf(&s, "  GRANTED:                 %s\n", strings.Join(changed, ", "))
	} else {
		pl.revoked = changed
		fmt.Fprintf(&s, "  REVOKED:                 %s\n", strings.Join(changed, ", "))
	}
	if len(extra) > 0 {
		fmt.Fprintf(&s, "  Also granted:            approval (operations.approve) for %s on this account\n", strings.Join(extra, ", "))
	}
	fmt.Fprintf(&s, "  Operations AFTER:        %s\n", grantsOf(pol))
	fmt.Fprintf(&s, "  templates.create/update only PREPARE: execution needs approval through the administrative channel\n")
	fmt.Fprintf(&s, "  The agent never gets operations.approve or administrative operations\n")
	nb, err := policyBytes(pol, cat)
	if err != nil {
		return nil, err
	}
	pl.summary = s.String()
	pl.files = []planFile{{pathPolicy, nb}}
	return pl, nil
}

// changePhrase: frase exacta de confirmación. El registro en modo directo exige además escribir el riesgo aceptado.
func changePhrase(c *changeProposal, sha string) string {
	p := fmt.Sprintf("APPLY %s %s %s", c.Kind, c.target(), sha[:8])
	if c.Kind == kindRegisterDirect {
		p += " " + riskToken
	}
	return p
}

func (e *Env) planEnable(c *changeProposal) (*changePlan, error) {
	enable := c.Kind == kindEnable
	conn, err := e.findConn(c.Alias)
	if err != nil {
		return nil, err
	}
	if enable {
		if conn.Environment == connections.EnvProd {
			return nil, errors.New("production blocked: no production connection is enabled until the agent is effectively isolated (D2)")
		}
		if probs := e.connProblems(*conn); len(probs) > 0 {
			return nil, fmt.Errorf("the connection cannot be enabled: %s", strings.Join(probs, "; "))
		}
	}
	out, changed, err := e.connSetDoc(c.Alias, enable, false)
	if err != nil {
		return nil, err
	}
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
	fmt.Fprintf(&s, "  Write credential:        %v\n", conn.CanWrite())
	fmt.Fprintf(&s, "  State:                   %v → %v\n", conn.Enabled, enable)
	if pol, perr := e.loadPolicy(); perr == nil {
		fmt.Fprintf(&s, "  Agent operations:        policy v%d: %s\n", pol.Version, strings.Join(pol.grantsOf(conn.Alias), " | "))
		if enable && pol.Version != 2 {
			fmt.Fprintf(&s, "  Warning:                 with a v1 policy no agent will have access to this connection\n")
		}
	}
	pl := &changePlan{engine: conn.Engine, env: conn.Environment}
	if !changed {
		pl.noop = true
		fmt.Fprintf(&s, "  Result:                  no change (already so): nothing is changed and the service is not restarted\n")
		pl.summary = s.String()
		return pl, nil
	}
	pl.summary = s.String()
	pl.files = []planFile{{pathConns, out}}
	return pl, nil
}

// ---------- apply ----------

func (e *Env) changeReview(c *changeProposal, sha string, pl *changePlan, dry bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n═════════ ADMINISTRATIVE CHANGE REVIEW ══════════\n")
	fmt.Fprintf(&b, "  Kind:                    %s\n", c.Kind)
	b.WriteString(pl.summary)
	fmt.Fprintf(&b, "  Proposal SHA-256:        %s\n", sha)
	fmt.Fprintf(&b, "  Reported origin:         %s\n", e.origin())
	if dry {
		fmt.Fprintf(&b, "  (dry run: no confirmation will be asked and nothing will be written)\n")
	}
	fmt.Fprintf(&b, "═════════════════════════════════════════════════\n")
	return b.String()
}

// changeApply aplica una propuesta de cambio con revisión humana interactiva.
func (e *Env) changeApply(file string, restart bool) (err error) {
	if err := e.requireRoot(); err != nil {
		return err
	}
	if file == "" {
		return errors.New("indique --proposal ARCHIVO")
	}
	raw, err := readSource(file, nil, maxProposalBytes) // UNA sola lectura
	if err != nil {
		return err
	}
	c, sha, err := parseChange(raw)
	if err != nil {
		return err
	}
	au := &adminAudit{Event: "change.apply", Kind: c.Kind, Alias: c.Alias, Identity: c.Identity, Outcome: "denied", ProposalSHA256: sha}
	noop := false
	defer func() {
		var res errResidue
		switch {
		case err == nil && noop:
			au.Outcome = "noop"
		case err == nil:
			au.Outcome = "applied"
		case errors.As(err, &res): // connection.remove: applied, but some material could not be deleted
			au.Outcome, au.Error = "applied", err.Error()
		case isCancel(err):
			au.Outcome, au.Error = "cancelled", err.Error()
		default:
			au.Error = err.Error()
		}
		e.logAdmin(au)
	}()
	pl, err := e.planChange(c)
	if err != nil {
		return err
	}
	au.Engine, au.Environment, au.Granted, au.Revoked = pl.engine, pl.env, pl.granted, pl.revoked
	if c.Identity == "" {
		au.Identity = ""
	}
	if e.DryRun {
		fmt.Fprint(e.Out, e.changeReview(c, sha, pl, true))
		if pl.noop {
			e.logf("DRY: no change")
		} else {
			e.logf("DRY: preconditions verified; nothing was changed")
		}
		return nil
	}
	if pl.noop { // resultado seguro y predecible: no se pide nada, no se escribe, no se reinicia
		fmt.Fprint(e.Out, e.changeReview(c, sha, pl, false))
		noop = true
		return nil
	}
	if err = e.auditPreflight(); err != nil {
		return err
	}
	hardenProcess()
	t, terr := e.openTerminal()
	if terr != nil {
		err = terr
		return err
	}
	defer t.Close()
	t.Write(e.changeReview(c, sha, pl, false))
	if err = e.confirmApply(t, changePhrase(c, sha), changeEscalation(c, pl)); err != nil {
		return err
	}
	au.Outcome = "started"
	if err = e.auditWrite(au); err != nil {
		au.Outcome = "denied"
		return fmt.Errorf("audit unavailable: nothing is applied: %w", unwrapPath(err))
	}
	au.Outcome = "failed"
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sig)
	fp := pl.fingerprint()
	e.RetireCreds = pl.retire // the regenerated drop-in must not keep loading a removed connection's credentials
	defer func() { e.RetireCreds = nil }()
	err = e.mutateConfig("change-"+strings.ReplaceAll(c.Kind, ".", "-"), restart, func() error {
		cur, perr := e.planChange(c) // el estado pudo cambiar mientras el operador revisaba: se recalcula y se compara
		if perr != nil {
			return perr
		}
		if cur.noop || cur.fingerprint() != fp {
			return errors.New("the state changed during the review: what was reviewed was not applied (repeat the procedure)")
		}
		for _, f := range cur.files {
			data := f.data
			if f.path == pathDirectAgents && c.Kind == kindRegisterDirect {
				if data, perr = e.stampDirect(data, c.Identity, sha); perr != nil {
					return perr
				}
			}
			if werr := e.writeAtomic(f.path, data, 0600); werr != nil {
				return werr
			}
		}
		for _, d := range cur.deleteConfig {
			if rerr := e.remove(d); rerr != nil {
				return rerr
			}
		}
		e.step("%s aplicado", c.Kind)
		return nil
	})
	if err == nil && (pl.groupAdd != "" || pl.groupDel != "") {
		err = e.applyGroupChange(pl)
	}
	// connection.remove: the new configuration is written and validated; only now is the material deleted.
	if err == nil && (len(pl.removeFiles) > 0 || len(pl.removeDirs) > 0) {
		if rerr := e.removeMaterial(pl); rerr != nil {
			err = errResidue{fmt.Sprintf("the connection was removed and the configuration is valid, but some material was not deleted: %v (delete it by hand or roll back with «rollback --backup»)", rerr)}
		} else {
			e.step("material of %s deleted (%s); the backup keeps its 0600 copy", c.Alias, strings.Join(append(append([]string{}, pl.removeFiles...), pl.removeDirs...), ", "))
		}
	}
	if len(sig) > 0 {
		e.logf("warning: a signal was received during the write; it was allowed to finish so as not to leave a half-done state")
	}
	return err
}

// ---------- consulta ----------

// policyShow muestra la política vigente (solo lectura): versión, identidades y permisos.
func (e *Env) policyShow() error {
	pol, err := e.loadPolicy()
	if err != nil {
		if isNotExist(err) {
			return errors.New("no policy installed")
		}
		return err
	}
	e.logf("policy: version %d", pol.Version)
	e.logf("identities:")
	for _, i := range pol.Identities {
		e.logf("  %-16s uid=%-6d role=%s", i.Name, i.UID, i.Role)
	}
	e.logf("Brevo account operations: %d", len(pol.Grants))
	for _, g := range pol.Grants {
		e.logf("  %s → %s: %s", g.Identity, g.Account, strings.Join(g.Operations, ", "))
	}
	if pol.Version == 2 {
		n := 0
		if pol.ConnectionGrants != nil {
			n = len(*pol.ConnectionGrants)
		}
		e.logf("connection operations (connection_grants): %d", n)
		if pol.ConnectionGrants != nil {
			for _, g := range *pol.ConnectionGrants {
				e.logf("  %s → %s: %s", g.Identity, g.Connection, strings.Join(g.Operations, ", "))
			}
		}
	} else {
		e.logf("connection operations: (v1 policy: none possible)")
	}
	return nil
}
