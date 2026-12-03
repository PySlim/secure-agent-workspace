package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/config"
)

// ---------- catálogo (accounts.json) ----------

type catAccount struct {
	ID         string `json:"id"`
	Alias      string `json:"alias"`
	Name       string `json:"name,omitempty"`
	Enabled    bool   `json:"enabled"`
	Credential string `json:"credential"`
}

type catalog struct {
	Version  int            `json:"version"`
	Accounts []catAccount   `json:"accounts"`
	Legacy   *config.Legacy `json:"legacy,omitempty"`
}

func (c *catalog) find(alias string) *catAccount {
	for i := range c.Accounts {
		if c.Accounts[i].Alias == alias {
			return &c.Accounts[i]
		}
	}
	return nil
}

func (e *Env) loadCatalog() (*catalog, error) {
	b, err := e.read(pathAccounts)
	if err != nil {
		return nil, err
	}
	if _, err = config.Parse(b); err != nil {
		return nil, fmt.Errorf("%s invalid: %w", pathAccounts, err)
	}
	var c catalog
	if err = json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// catalogBytes serializa y VALIDA con el mismo analizador que el servicio.
func catalogBytes(c *catalog) ([]byte, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if _, err = config.Parse(b); err != nil {
		return nil, fmt.Errorf("resulting catalog invalid: %w", err)
	}
	return b, nil
}

// ---------- política (policy.json) ----------

type polIdentity struct {
	Name string `json:"name"`
	UID  uint32 `json:"uid"`
	Role string `json:"role"`
}

type polGrant struct {
	Identity   string   `json:"identity"`
	Account    string   `json:"account"`
	Operations []string `json:"operations"`
}

type polConnGrant struct {
	Identity   string   `json:"identity"`
	Connection string   `json:"connection"`
	Operations []string `json:"operations"`
}

// policy conserva TODO el documento: los campos conocidos tipados y cualquier otro (clave de primer nivel que una
// versión futura añada) en Extra, de modo que reescribirlo NUNCA descarte información. ConnectionGrants es un
// puntero: nil = el documento no lo tenía (v1); no nil = se conserva aunque esté vacío. La versión jamás cambia
// por efecto colateral (migrar v1→v2 es una orden explícita aparte).
type policy struct {
	Version          int
	Identities       []polIdentity
	Grants           []polGrant
	ConnectionGrants *[]polConnGrant
	Limits           json.RawMessage
	Extra            map[string]json.RawMessage
}

var policyKnown = map[string]bool{"version": true, "identities": true, "grants": true, "connection_grants": true, "limits": true}

func (p *policy) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*p = policy{}
	dec := func(k string, dst any) error {
		if v, ok := raw[k]; ok {
			return json.Unmarshal(v, dst)
		}
		return nil
	}
	if err := dec("version", &p.Version); err != nil {
		return err
	}
	if err := dec("identities", &p.Identities); err != nil {
		return err
	}
	if err := dec("grants", &p.Grants); err != nil {
		return err
	}
	if v, ok := raw["connection_grants"]; ok {
		var cg []polConnGrant
		if err := json.Unmarshal(v, &cg); err != nil {
			return err
		}
		if cg == nil { // «null» explícito: se conserva como lista vacía
			cg = []polConnGrant{}
		}
		p.ConnectionGrants = &cg
	}
	if v, ok := raw["limits"]; ok {
		p.Limits = v
	}
	for k, v := range raw {
		if !policyKnown[k] {
			if p.Extra == nil {
				p.Extra = map[string]json.RawMessage{}
			}
			p.Extra[k] = v
		}
	}
	return nil
}

func (p policy) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	first := true
	put := func(k string, v any) error {
		vb, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if !first {
			buf.WriteByte(',')
		}
		first = false
		kb, _ := json.Marshal(k)
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(vb)
		return nil
	}
	if err := put("version", p.Version); err != nil {
		return nil, err
	}
	if err := put("identities", nz(p.Identities)); err != nil {
		return nil, err
	}
	if err := put("grants", nz(p.Grants)); err != nil {
		return nil, err
	}
	if p.ConnectionGrants != nil {
		if err := put("connection_grants", nz(*p.ConnectionGrants)); err != nil {
			return nil, err
		}
	}
	if len(p.Limits) > 0 {
		if err := put("limits", p.Limits); err != nil {
			return nil, err
		}
	}
	for _, k := range sortedKeys(p.Extra) {
		if err := put(k, p.Extra[k]); err != nil {
			return nil, err
		}
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// nz evita «null» para listas vacías.
func nz[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (e *Env) loadPolicy() (*policy, error) {
	b, err := e.read(pathPolicy)
	if err != nil {
		return nil, err
	}
	if _, err = auth.Parse(b); err != nil {
		return nil, fmt.Errorf("%s invalid: %w", pathPolicy, err)
	}
	var p policy
	if err = json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func policyBytes(p *policy, c *catalog) ([]byte, error) {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	pol, err := auth.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("resulting policy invalid: %w", err)
	}
	if c != nil {
		cb, err := catalogBytes(c)
		if err != nil {
			return nil, err
		}
		cat, _ := config.Parse(cb)
		if err = pol.CheckCatalog(cat); err != nil {
			return nil, fmt.Errorf("policy inconsistent with the catalog: %w", err)
		}
	}
	return b, nil
}

func (p *policy) ensureIdentity(name string, uid uint32, role string) error {
	for _, i := range p.Identities {
		if i.Name == name {
			if i.UID != uid || i.Role != role {
				return fmt.Errorf("identity %q already exists in the policy with another uid/role (uid %d, role %s)", name, i.UID, i.Role)
			}
			return nil
		}
		if i.UID == uid {
			return fmt.Errorf("uid %d is already assigned to %q", uid, i.Name)
		}
	}
	p.Identities = append(p.Identities, polIdentity{name, uid, role})
	return nil
}

func (p *policy) grant(identity, account string, ops []string) {
	for i := range p.Grants {
		if p.Grants[i].Identity == identity && p.Grants[i].Account == account {
			set := map[string]bool{}
			for _, o := range p.Grants[i].Operations {
				set[o] = true
			}
			for _, o := range ops {
				if !set[o] {
					p.Grants[i].Operations = append(p.Grants[i].Operations, o)
				}
			}
			return
		}
	}
	p.Grants = append(p.Grants, polGrant{identity, account, ops})
}

// ---------- configuración del instalador ----------

// cfgOpts: lo necesario para generar o completar la política.
type cfgOpts struct {
	AgentOps  []string // operaciones del agente (por defecto lectura + preparar)
	Approvers []string // usuarios aprobadores (por defecto root)
	NoApprove bool
	// NoIdentities: no se crearán identidades (--no-identities), así que el agente debe existir ya (el dry-run lo comprueba igual que la ejecución real).
	NoIdentities bool
}

var defaultAgentOps = []string{"templates.list", "templates.get", "templates.create", "templates.update"}

func parseOps(s string) ([]string, error) {
	if s == "" {
		return defaultAgentOps, nil
	}
	m := map[string]string{"list": "templates.list", "get": "templates.get", "create": "templates.create", "update": "templates.update"}
	var out []string
	for _, x := range strings.Split(s, ",") {
		x = strings.TrimSpace(x)
		full, ok := m[x]
		if !ok {
			return nil, fmt.Errorf("unknown operation %q (list,get,create,update)", x)
		}
		out = append(out, full)
	}
	return out, nil
}

// validateIdentityChoices comprueba, SIN modificar nada, las elecciones de identidades: se usa tanto al aplicarlas como en el dry-run
// (F-B1-3) para que ambos acepten o rechacen lo mismo. El agente (worker) puede no existir todavía (se creará); si existe no puede ser
// root; cada aprobador debe existir y no puede ser el mismo usuario (nombre o UID) que el agente.
func (e *Env) validateIdentityChoices(o cfgOpts) error {
	w, wExists := e.user(e.Names.Worker)
	if !wExists && o.NoIdentities {
		return fmt.Errorf("identity %s does not exist (create it with install, or use --no-identities if it exists under another name)", e.Names.Worker)
	}
	if wExists && w.UID == 0 {
		return errors.New("the agent cannot be root")
	}
	apps := o.Approvers
	if len(apps) == 0 {
		apps = []string{"root"}
	}
	for _, a := range apps {
		u, ok := e.user(a)
		if !ok {
			return fmt.Errorf("approver %q does not exist on the system", a)
		}
		if a == e.Names.Worker || (wExists && u.UID == w.UID) {
			return fmt.Errorf("approver %q has the same UID as the agent: there would be no separation", a)
		}
	}
	return nil
}

// applyIdentities añade las identidades del modelo (agente y aprobadores) a la política.
func (e *Env) applyIdentities(p *policy, o cfgOpts) error {
	w, ok := e.user(e.Names.Worker)
	if !ok {
		return fmt.Errorf("identity %s does not exist (create it with install, or use --no-identities if it exists under another name)", e.Names.Worker)
	}
	if err := e.validateIdentityChoices(o); err != nil {
		return err
	}
	if err := p.ensureIdentity(e.Names.Worker, uint32(w.UID), "agent"); err != nil {
		return err
	}
	apps := o.Approvers
	if len(apps) == 0 {
		apps = []string{"root"}
	}
	for _, a := range apps {
		u, _ := e.user(a)
		if err := p.ensureIdentity(a, uint32(u.UID), "approver"); err != nil {
			return err
		}
		if err := e.ensureApproverAccess(a); err != nil {
			return err
		}
	}
	return nil
}

func approverNames(p *policy) []string {
	var out []string
	for _, i := range p.Identities {
		if i.Role == "approver" {
			out = append(out, i.Name)
		}
	}
	return out
}

// ---------- validación previa a activar ----------

// validateConfig comprueba catálogo, política, coherencia entre ambos y credenciales
// (existencia, tipo y modo; NUNCA su contenido).
func (e *Env) validateConfig() (*catalog, *policy, error) {
	cat, err := e.loadCatalog()
	if err != nil {
		return nil, nil, err
	}
	pol, err := e.loadPolicy()
	if err != nil {
		return nil, nil, err
	}
	pb, err := policyBytes(pol, cat)
	if err != nil {
		return nil, nil, err
	}
	var errs []string
	for _, a := range cat.Accounts {
		if !a.Enabled {
			continue
		}
		p := credDir + "/" + a.Credential
		if !e.exists(p) && a.Credential == "brevo_api_key" && e.exists(pathV01Key) {
			p = pathV01Key
		}
		if err := e.checkSecretFile(p); err != nil {
			errs = append(errs, fmt.Sprintf("account %s: %v", a.Alias, err))
		}
	}
	if len(errs) > 0 {
		return nil, nil, errors.New(strings.Join(errs, "; "))
	}
	// catálogo de conexiones (opcional): analizador del servidor, coherencia con cuentas y política, y material protegido
	if _, err := e.validateConns(cat, pb); err != nil {
		return nil, nil, err
	}
	return cat, pol, nil
}

// checkSecretFile: archivo regular, no enlace, modo 0600 (o más estricto), no vacío, y root si es posible.
func (e *Env) checkSecretFile(sysPath string) error {
	fi, err := os.Lstat(e.P(sysPath))
	if err != nil {
		return fmt.Errorf("credential %s is missing", sysPath)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", sysPath)
	}
	if fi.Mode().Perm()&0177 != 0 {
		return fmt.Errorf("%s has mode %o (0600 is required)", sysPath, fi.Mode().Perm())
	}
	if fi.Size() == 0 || fi.Size() > 1024 {
		return fmt.Errorf("%s has an invalid size (%d)", sysPath, fi.Size())
	}
	if !e.NoChown {
		if uid, ok := fileUID(fi); ok && uid != 0 {
			return fmt.Errorf("%s is not owned by root", sysPath)
		}
	}
	return nil
}

func readKey(file string, stdin io.Reader) (string, error) {
	var b []byte
	var err error
	if file != "" {
		b, err = os.ReadFile(file)
	} else {
		b, err = io.ReadAll(io.LimitReader(stdin, 4096))
	}
	if err != nil {
		return "", err
	}
	k := strings.TrimSpace(string(b))
	if !strings.HasPrefix(k, "xkeysib-") || len(k) < 20 || len(k) > 512 || strings.ContainsAny(k, " \t\r\n\x00") {
		return "", errors.New("the key does not have the expected format of a Brevo API key (xkeysib-…)")
	}
	return k, nil
}

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// ensureApproverAccess: un aprobador humano (no root) necesita pertenecer al grupo administrativo
// para atravesar /run/secure-executor-admin. Se añade solo a los aprobadores declarados.
func (e *Env) ensureApproverAccess(user string) error {
	u, ok := e.user(user)
	if !ok || u.UID == 0 || contains(e.groupsOf(user), e.Names.AdminGrp) {
		return nil
	}
	e.step("add approver %s to group %s (needed to use the administrative channel)", user, e.Names.AdminGrp)
	return e.runCmd("usermod", "-aG", e.Names.AdminGrp, user)
}
