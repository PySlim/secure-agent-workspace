package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"

	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
)

// ADM-005: incorporar la credencial de ESCRITURA a una conexión PostgreSQL existente (sin ella), con el MISMO mecanismo interactivo
// de ADM-002/003 (propuesta canónica con SHA-256 → revisión en /dev/tty → frase con hash → contraseña sin eco ×2 → escritura atómica
// con respaldo, validación, reversión y auditoría):
//
//	connection credentials propose-write --alias A --write-user U --out ARCHIVO   (sin root, sin secretos)
//	connection credentials apply-write   --proposal ARCHIVO [--restart]           (root, terminal real)
//
// La propuesta contiene SOLO datos no secretos: el alias y el usuario PostgreSQL de escritura. Lo único que cambia es:
//   - un archivo NUEVO db_<alias>_write (0600, root) con la contraseña, y
//   - el campo credentials.write de ESA conexión en connections.json (más la línea LoadCredential que regenera mutateConfig).
//
// NO cambia: la política ni ningún permiso (pg.change y operations.approve siguen sin concederse: son un cambio aparte,
// «change propose --kind grants.update»), el estado de habilitación, ni ninguna otra conexión o campo. No rota ni sustituye
// credenciales. No reinicia el servicio (solo con --restart explícito).
//
// DECISIÓN ABIERTA PARA EL PO: el analizador del servidor (internal/connections) exige que el usuario de escritura sea DISTINTO
// del de lectura; se respeta (cambiarlo exigiría modificar el daemon). Por eso aquí se rechaza el mismo usuario con un mensaje claro.

const (
	writeCredFormat = "secure-executor/write-credential-proposal"
	kindWriteCred   = "connection.write-credential"
)

type writeCredProposal struct {
	SchemaVersion int    `json:"schema_version"`
	Kind          string `json:"kind"`
	Alias         string `json:"alias"`
	WriteUser     string `json:"write_user"`
}

// writeCredEnvs son los únicos ambientes admitidos (producción queda excluida por construcción, no por negación).
var writeCredEnvs = map[string]bool{connections.EnvDev: true, connections.EnvQA: true, connections.EnvStaging: true}

func (p *writeCredProposal) validate() error {
	if p.SchemaVersion != proposalSchema {
		return fmt.Errorf("schema_version %d not supported (this version understands %d)", p.SchemaVersion, proposalSchema)
	}
	if p.Kind != kindWriteCred {
		return fmt.Errorf("invalid kind %q (expected %s)", p.Kind, kindWriteCred)
	}
	if err := config.ValidateAlias(p.Alias); err != nil {
		return fmt.Errorf("invalid alias: %w", err)
	}
	if p.WriteUser == "" || !okText(p.WriteUser, 253) {
		return errors.New("write_user is required: UTF-8 text without spaces or control characters, ≤ 253 bytes")
	}
	return nil
}

func (p *writeCredProposal) canonical() ([]byte, error) { return json.Marshal(p) }

func encodeWriteCred(p *writeCredProposal) ([]byte, string, error) {
	if err := p.validate(); err != nil {
		return nil, "", err
	}
	canon, err := p.canonical()
	if err != nil {
		return nil, "", err
	}
	file, sha := writeEnvelope(writeCredFormat, canon)
	return file, sha, nil
}

func parseWriteCred(b []byte) (*writeCredProposal, string, error) {
	raw, sha, err := openEnvelope(b, writeCredFormat)
	if err != nil {
		return nil, "", err
	}
	var p writeCredProposal
	if err := decodeCanonical(raw, &p); err != nil {
		return nil, "", err
	}
	if err := p.validate(); err != nil {
		return nil, "", err
	}
	return &p, sha, nil
}

func (p *writeCredProposal) phrase(sha string) string {
	return fmt.Sprintf("APPLY %s %s %s", kindWriteCred, p.Alias, sha[:8])
}

// writeCredPropose genera la propuesta (sin root, sin secretos, sin leer nada protegido).
func (e *Env) writeCredPropose(p *writeCredProposal, out string) error {
	p.SchemaVersion, p.Kind = proposalSchema, kindWriteCred
	file, sha, err := encodeWriteCred(p)
	if err != nil {
		return err
	}
	if out == "" {
		return errors.New("give --out FILE (the proposal is never printed nor silently overwritten)")
	}
	if e.DryRun {
		e.logf("DRY: would write the proposal %s (sha256 %s)", filepath.Base(out), sha)
		return nil
	}
	if err = writeNewFile(out, file); err != nil {
		return err
	}
	e.logf("✓ proposal %s written to %s (no secrets)", kindWriteCred, out)
	e.logf("  sha256: %s", sha)
	e.logf("  Review it and apply it as root in YOUR terminal:  secure-executor-ctl connection credentials apply-write --proposal %s", out)
	e.logf("  You will be asked to type:  %s", p.phrase(sha))
	return nil
}

// ---------- plan (cálculo puro sobre el estado vigente; nada se escribe) ----------

type writeCredPlan struct {
	conn       connections.Connection
	ref        string // nombre de la credencial (y del archivo) nueva
	secretPath string
	catalog    []byte // connections.json resultante
	policySum  string // SHA-256 de policy.json: no debe cambiar
	summary    string
}

func (pl *writeCredPlan) fingerprint() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%d\x00", pathConns, len(pl.catalog))
	h.Write(pl.catalog)
	fmt.Fprintf(h, "%s\x00%s\x00%s", pl.secretPath, pl.policySum, pl.conn.ID)
	return hex.EncodeToString(h.Sum(nil))
}

func (e *Env) planWriteCred(p *writeCredProposal) (*writeCredPlan, error) {
	if !e.installed() {
		return nil, errors.New("Secure Executor is not installed: run «install» first")
	}
	conn, err := e.findConn(p.Alias)
	if err != nil {
		return nil, err
	}
	switch {
	case conn.Engine != connections.Postgres:
		return nil, fmt.Errorf("connection %q is %s: only PostgreSQL accepts a write credential (Oracle is read-only in v0.3.0)", p.Alias, conn.Engine)
	case conn.Environment == connections.EnvProd:
		return nil, errors.New("production blocked: write credentials are not allowed in production (PO decision D2)")
	case !writeCredEnvs[conn.Environment]:
		return nil, fmt.Errorf("environment %q not allowed: only dev, qa or staging", conn.Environment)
	case conn.Write != nil:
		return nil, fmt.Errorf("connection %q already has a write credential (user %q): this command neither replaces nor rotates credentials", p.Alias, conn.Write.User)
	case p.WriteUser == conn.Read.User:
		return nil, errors.New("the write user is the SAME as the read user: the server requires distinct technical users (read and write) and would not start; create a separate write role in PostgreSQL")
	}
	ref := connNamesFor(p.Alias).write
	sp := credDir + "/" + ref
	if e.exists(sp) {
		return nil, fmt.Errorf("%s already exists: existing material is not overwritten (check it by hand; this command does not rotate credentials)", sp)
	}
	conns, err := e.loadConns()
	if err != nil {
		return nil, err
	}
	for _, c := range conns.Connections {
		users, pems, wallet, wpass := connRefs(c)
		for _, r := range append(append(users, pems...), wallet, wpass) {
			if r == ref {
				return nil, fmt.Errorf("credential name %q is already referenced by connection %q", ref, c.Alias)
			}
		}
	}
	if cat, cerr := e.loadCatalog(); cerr == nil {
		for _, a := range cat.Accounts {
			if a.Credential == ref {
				return nil, fmt.Errorf("credential name %q already belongs to a Brevo account", ref)
			}
		}
	}
	polB, err := e.read(pathPolicy)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", unwrapPath(err))
	}
	oldB, err := e.read(pathConns)
	if err != nil {
		return nil, err
	}
	newB, err := e.writeCredDoc(p.Alias, p.WriteUser, ref)
	if err != nil {
		return nil, err
	}
	if err = writeCredPreserves(oldB, newB, p.Alias, p.WriteUser, ref); err != nil {
		return nil, err
	}
	ps := sha256.Sum256(polB)
	pl := &writeCredPlan{conn: *conn, ref: ref, secretPath: sp, catalog: newB, policySum: hex.EncodeToString(ps[:])}
	pl.summary = e.writeCredSummary(conn, p, ref, sp)
	return pl, nil
}

func (e *Env) writeCredSummary(c *connections.Connection, p *writeCredProposal, ref, sp string) string {
	dest := c.Database
	var s strings.Builder
	fmt.Fprintf(&s, "  Connection:              %s (%s)\n", c.Alias, c.ID)
	fmt.Fprintf(&s, "  Engine:                  PostgreSQL\n")
	fmt.Fprintf(&s, "  Project / environment:   %s / %s\n", c.Project, c.Environment)
	fmt.Fprintf(&s, "  Target:                  %s:%d %s\n", c.Host, c.Port, dest)
	fmt.Fprintf(&s, "  Enabled:                 %v   (does NOT change)\n", c.Enabled)
	fmt.Fprintf(&s, "  Read user:               %s   (does NOT change; credential %s)\n", c.Read.User, c.Read.Secret)
	fmt.Fprintf(&s, "  Write user:              (none) → %s\n", p.WriteUser)
	fmt.Fprintf(&s, "  New credential:          %s   (NEW file %s, root, 0600; nothing is overwritten)\n", ref, sp)
	fmt.Fprintf(&s, "  You will be asked for:   the write user's password, twice, without echo\n")
	if pol, err := e.loadPolicy(); err == nil {
		fmt.Fprintf(&s, "  Agent operations:        policy v%d, UNCHANGED: %s\n", pol.Version, strings.Join(pol.grantsOf(c.Alias), " | "))
	}
	fmt.Fprintf(&s, "  This command does NOT grant: pg.change or operations.approve (a separate change, with its own review)\n")
	fmt.Fprintf(&s, "  Service:                 not restarted (only with --restart); LoadCredential is regenerated in the drop-in\n")
	return s.String()
}

// writeCredDoc devuelve connections.json con credentials.write añadido a UNA conexión; el resto, sin tocar.
func (e *Env) writeCredDoc(alias, user, ref string) ([]byte, error) {
	cf, err := e.loadConnsFile()
	if err != nil {
		return nil, err
	}
	idx, _, err := cf.aliasIndex()
	if err != nil {
		return nil, err
	}
	i, ok := idx[alias]
	if !ok {
		return nil, fmt.Errorf("connection %q does not exist", alias)
	}
	var m map[string]json.RawMessage
	if err = json.Unmarshal(cf.Connections[i], &m); err != nil {
		return nil, err
	}
	var creds map[string]json.RawMessage
	if err = json.Unmarshal(m["credentials"], &creds); err != nil {
		return nil, errors.New("the connection has no readable «credentials»")
	}
	if _, has := creds["write"]; has {
		return nil, errors.New("the connection already declares «credentials.write»: it is not replaced")
	}
	wb, err := json.Marshal(struct {
		User   string `json:"user"`
		Secret string `json:"secret"`
	}{user, ref})
	if err != nil {
		return nil, err
	}
	creds["write"] = wb
	cb, err := marshalSorted(creds, []string{"read", "write"})
	if err != nil {
		return nil, err
	}
	m["credentials"] = cb
	nb, err := marshalSorted(m, connKeyOrder)
	if err != nil {
		return nil, err
	}
	cf.Connections[i] = nb
	return cf.bytes() // valida con el analizador del servidor
}

// writeCredPreserves comprueba que el catálogo nuevo es EXACTAMENTE el anterior más credentials.write de la conexión indicada.
func writeCredPreserves(oldB, newB []byte, alias, user, ref string) error {
	var o, n map[string]any
	if err := json.Unmarshal(oldB, &o); err != nil {
		return err
	}
	if err := json.Unmarshal(newB, &n); err != nil {
		return err
	}
	found := false
	nc, _ := n["connections"].([]any)
	for _, x := range nc {
		el, _ := x.(map[string]any)
		if el["alias"] != alias {
			continue
		}
		found = true
		cr, _ := el["credentials"].(map[string]any)
		w, _ := cr["write"].(map[string]any)
		if len(w) != 2 || w["user"] != user || w["secret"] != ref {
			return errors.New("verification: credentials.write is not the expected one")
		}
		delete(cr, "write")
	}
	if !found {
		return errors.New("verification: the connection is not in the resulting catalog")
	}
	if !reflect.DeepEqual(o, n) {
		return errors.New("verification: the resulting catalog differs from the previous one in more than credentials.write: not applied")
	}
	return nil
}

// ---------- apply ----------

func (e *Env) writeCredReview(sha string, pl *writeCredPlan, dry bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n══════ REVIEW: WRITE CREDENTIAL ══════\n")
	fmt.Fprintf(&b, "  Kind:                    %s\n", kindWriteCred)
	b.WriteString(pl.summary)
	fmt.Fprintf(&b, "  Proposal SHA-256:        %s\n", sha)
	fmt.Fprintf(&b, "  Reported origin:         %s\n", e.origin())
	if dry {
		fmt.Fprintf(&b, "  (dry run: no confirmation or password will be asked and nothing will be written)\n")
	}
	fmt.Fprintf(&b, "═════════════════════════════════════════════\n")
	return b.String()
}

// writeCredApply aplica la propuesta con revisión humana interactiva.
func (e *Env) writeCredApply(file string, restart bool) (err error) {
	if err := e.requireRoot(); err != nil {
		return err
	}
	if file == "" {
		return errors.New("give --proposal FILE")
	}
	raw, err := readSource(file, nil, maxProposalBytes) // UNA sola lectura
	if err != nil {
		return err
	}
	p, sha, err := parseWriteCred(raw)
	if err != nil {
		return err
	}
	au := &adminAudit{Event: "connection.credentials.apply-write", Kind: kindWriteCred, Alias: p.Alias, WriteUser: p.WriteUser, Outcome: "denied", ProposalSHA256: sha}
	defer func() {
		switch {
		case err == nil:
			au.Outcome = "applied"
		case isCancel(err):
			au.Outcome, au.Error = "cancelled", err.Error()
		default:
			au.Error = err.Error()
		}
		e.logAdmin(au)
	}()
	pl, err := e.planWriteCred(p)
	if err != nil {
		return err
	}
	au.Engine, au.Environment = pl.conn.Engine, pl.conn.Environment
	if e.DryRun { // simulacro fiel: mismas validaciones y mismo camino de escritura, con un valor ficticio, sin escribir
		fmt.Fprint(e.Out, e.writeCredReview(sha, pl, true))
		if err = e.writeCredWrite(p, pl, "dry-run", false); err != nil {
			return err
		}
		e.logf("DRY: preconditions verified; nothing was changed")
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
	t.Write(e.writeCredReview(sha, pl, false))
	want := p.phrase(sha)
	if err = e.confirmApply(t, want, ""); err != nil {
		return err
	}
	pw, err := askSecret(t, "Password of write user «"+p.WriteUser+"»")
	if err != nil {
		return err
	}
	if rb, rerr := e.read(credDir + "/" + pl.conn.Read.Secret); rerr == nil {
		same := strings.TrimRight(string(rb), "\r\n") == pw
		for i := range rb {
			rb[i] = 0
		}
		if same {
			err = errors.New("read and write must use different credentials")
			return err
		}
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
	err = e.writeCredWrite(p, pl, pw, restart)
	if len(sig) > 0 {
		e.logf("warning: a signal was received during the write; it was allowed to finish so as not to leave a half-done state")
	}
	return err
}

// writeCredWrite: respaldo → (plan recalculado y comparado) → secreto NUEVO → catálogo → verificación → LoadCredential → [reinicio].
func (e *Env) writeCredWrite(p *writeCredProposal, pl *writeCredPlan, pw string, restart bool) error {
	fp := pl.fingerprint()
	return e.mutateConfig("write-credential", restart, func() error {
		cur, perr := e.planWriteCred(p) // el estado pudo cambiar mientras el operador revisaba
		if perr != nil {
			return perr
		}
		if cur.fingerprint() != fp {
			return errors.New("the state changed during the review: what was reviewed was not applied (repeat the procedure)")
		}
		if err := e.mkdir(credDir, 0700); err != nil {
			return err
		}
		if err := e.writeAtomic(cur.secretPath, []byte(pw+"\n"), 0600); err != nil {
			return err
		}
		if err := e.fp("wcred-after-secret"); err != nil {
			return err
		}
		if err := e.writeAtomic(pathConns, cur.catalog, 0600); err != nil {
			return err
		}
		if !e.DryRun { // la política no se toca: se comprueba, no se supone
			pb, err := e.read(pathPolicy)
			if err != nil {
				return err
			}
			if s := sha256.Sum256(pb); hex.EncodeToString(s[:]) != cur.policySum {
				return errors.New("the policy changed during the operation")
			}
		}
		e.step("write credential of %s added (user %s; file 0600; agent operations unchanged)", p.Alias, p.WriteUser)
		return nil
	})
}
