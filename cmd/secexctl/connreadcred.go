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
	"strconv"
	"strings"
	"syscall"

	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
)

// ADM-006: SUSTITUIR el usuario/credencial de LECTURA de una conexión PostgreSQL existente (dev|qa|staging), con el mismo mecanismo
// interactivo de ADM-002/003/005:
//
//	connection credentials propose-read --alias A --read-user U --out ARCHIVO   (sin root, sin secretos)
//	connection credentials apply-read   --proposal ARCHIVO [--restart]          (root, terminal real)
//
// Diseño de la sustitución (evaluado frente a «sobrescribir el archivo»):
//   - La contraseña nueva va a un archivo NUEVO (db_<alias>_read_gN, 0600 root). Nunca se sobrescribe el archivo vigente: mientras
//     la nueva configuración no esté validada (y, con --restart, activada), el secreto anterior sigue intacto y referenciado.
//   - connections.json cambia SOLO credentials.read.{user,secret} de esa conexión (DeepEqual del resto) y la política no cambia (hash).
//   - mutateConfig respalda TODO credentials/ (incluida la credencial anterior), valida con el analizador del servidor, regenera el
//     LoadCredential desde el catálogo (la referencia anterior desaparece del drop-in) y, ante cualquier error, restaura (los archivos
//     nuevos se apartan, los borrados se recrean).
//   - SOLO después de que todo lo anterior haya salido bien se retira el archivo de la credencial anterior (si ninguna otra conexión ni
//     cuenta lo referencia). El respaldo conserva su copia 0600 para poder revertir con «rollback --backup».
//
// NO cambia: ID, alias, proyecto, ambiente, destino, TLS, límites, habilitación, credencial de escritura, política. No crea ni modifica
// roles de PostgreSQL. No reinicia el servicio (solo con --restart). Un servicio ya en marcha conserva en memoria la credencial anterior
// hasta que se reinicie.

const (
	readCredFormat = "secure-executor/read-credential-proposal"
	kindReadCred   = "connection.read-credential"
)

type readCredProposal struct {
	SchemaVersion int    `json:"schema_version"`
	Kind          string `json:"kind"`
	Alias         string `json:"alias"`
	ReadUser      string `json:"read_user"`
}

func (p *readCredProposal) validate() error {
	if p.SchemaVersion != proposalSchema {
		return fmt.Errorf("schema_version %d not supported (this version understands %d)", p.SchemaVersion, proposalSchema)
	}
	if p.Kind != kindReadCred {
		return fmt.Errorf("invalid kind %q (expected %s)", p.Kind, kindReadCred)
	}
	if err := config.ValidateAlias(p.Alias); err != nil {
		return fmt.Errorf("invalid alias: %w", err)
	}
	if p.ReadUser == "" || !okText(p.ReadUser, 253) {
		return errors.New("read_user is required: UTF-8 text without spaces or control characters, ≤ 253 bytes")
	}
	return nil
}

func encodeReadCred(p *readCredProposal) ([]byte, string, error) {
	if err := p.validate(); err != nil {
		return nil, "", err
	}
	canon, err := json.Marshal(p)
	if err != nil {
		return nil, "", err
	}
	file, sha := writeEnvelope(readCredFormat, canon)
	return file, sha, nil
}

func parseReadCred(b []byte) (*readCredProposal, string, error) {
	raw, sha, err := openEnvelope(b, readCredFormat)
	if err != nil {
		return nil, "", err
	}
	var p readCredProposal
	if err := decodeCanonical(raw, &p); err != nil {
		return nil, "", err
	}
	if err := p.validate(); err != nil {
		return nil, "", err
	}
	return &p, sha, nil
}

func (p *readCredProposal) phrase(sha string) string {
	return fmt.Sprintf("APPLY %s %s %s", kindReadCred, p.Alias, sha[:8])
}

func (e *Env) readCredPropose(p *readCredProposal, out string) error {
	p.SchemaVersion, p.Kind = proposalSchema, kindReadCred
	file, sha, err := encodeReadCred(p)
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
	e.logf("✓ proposal %s written to %s (no secrets)", kindReadCred, out)
	e.logf("  sha256: %s", sha)
	e.logf("  Review it and apply it as root in YOUR terminal:  secure-executor-ctl connection credentials apply-read --proposal %s", out)
	e.logf("  You will be asked to type:  %s", p.phrase(sha))
	return nil
}

// ---------- plan (cálculo puro sobre el estado vigente; nada se escribe) ----------

type readCredPlan struct {
	conn       connections.Connection
	newRef     string
	newPath    string
	oldRef     string
	oldPath    string
	removeOld  bool // el material anterior se retira tras validar (nadie más lo referencia)
	catalog    []byte
	policySum  string
	oldSum     string // SHA-256 del archivo anterior (detecta cambios mientras se revisa)
	writeSum   string // SHA-256 de la credencial de escritura (si existe): no debe cambiar
	summary    string
	restartTxt string
}

func (pl *readCredPlan) fingerprint() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%d\x00", pathConns, len(pl.catalog))
	h.Write(pl.catalog)
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%v\x00%s\x00%s", pl.newPath, pl.oldPath, pl.policySum, pl.conn.ID, pl.removeOld, pl.oldSum, pl.writeSum)
	return hex.EncodeToString(h.Sum(nil))
}

func fileSum(e *Env, sp string) string {
	b, err := e.read(sp)
	if err != nil {
		return ""
	}
	s := sha256.Sum256(b)
	for i := range b {
		b[i] = 0
	}
	return hex.EncodeToString(s[:])
}

func (e *Env) planReadCred(p *readCredProposal) (*readCredPlan, error) {
	if !e.installed() {
		return nil, errors.New("Secure Executor is not installed: run «install» first")
	}
	conn, err := e.findConn(p.Alias)
	if err != nil {
		return nil, err
	}
	switch {
	case conn.Engine != connections.Postgres:
		return nil, fmt.Errorf("connection %q is %s: only the credential of PostgreSQL connections can be replaced", p.Alias, conn.Engine)
	case conn.Environment == connections.EnvProd:
		return nil, errors.New("production blocked: credentials are not replaced in production (PO decision D2)")
	case !writeCredEnvs[conn.Environment]:
		return nil, fmt.Errorf("environment %q not allowed: only dev, qa or staging", conn.Environment)
	case p.ReadUser == conn.Read.User:
		return nil, fmt.Errorf("the proposed read user is the SAME as the current one (%q): this replaces the user, it does not rotate a password", conn.Read.User)
	case conn.Write != nil && p.ReadUser == conn.Write.User:
		return nil, errors.New("the proposed read user is the configured write user: the server requires distinct technical users")
	}
	conns, err := e.loadConns()
	if err != nil {
		return nil, err
	}
	cat, _ := e.loadCatalog()
	used := func(ref string) bool {
		for _, c := range conns.Connections {
			users, pems, wallet, wpass := connRefs(c)
			for _, r := range append(append(users, pems...), wallet, wpass) {
				if r == ref {
					return true
				}
			}
		}
		if cat != nil {
			for _, a := range cat.Accounts {
				if a.Credential == ref {
					return true
				}
			}
		}
		return false
	}
	base := connNamesFor(p.Alias).read
	var newRef string
	for n := 2; n < 1000; n++ {
		cand := base + "_g" + strconv.Itoa(n)
		if !used(cand) && !e.exists(credDir+"/"+cand) {
			newRef = cand
			break
		}
	}
	if newRef == "" {
		return nil, errors.New("there is no free credential name for the new credential")
	}
	oldRef := conn.Read.Secret
	oldPath, newPath := credDir+"/"+oldRef, credDir+"/"+newRef
	// ¿alguien más usa el material anterior? entonces NO se retira (solo se deja de referenciar desde esta conexión)
	shared := false
	for _, c := range conns.Connections {
		if c.Alias == p.Alias {
			if c.Write != nil && c.Write.Secret == oldRef {
				shared = true
			}
			continue
		}
		users, pems, wallet, wpass := connRefs(c)
		for _, r := range append(append(users, pems...), wallet, wpass) {
			if r == oldRef {
				shared = true
			}
		}
	}
	if cat != nil {
		for _, a := range cat.Accounts {
			if a.Credential == oldRef {
				shared = true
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
	newB, err := e.readCredDoc(p.Alias, p.ReadUser, newRef)
	if err != nil {
		return nil, err
	}
	if err = readCredPreserves(oldB, newB, p.Alias, p.ReadUser, newRef); err != nil {
		return nil, err
	}
	ps := sha256.Sum256(polB)
	pl := &readCredPlan{conn: *conn, newRef: newRef, newPath: newPath, oldRef: oldRef, oldPath: oldPath, removeOld: !shared && e.exists(oldPath),
		catalog: newB, policySum: hex.EncodeToString(ps[:]), oldSum: fileSum(e, oldPath)}
	if conn.Write != nil {
		pl.writeSum = fileSum(e, credDir+"/"+conn.Write.Secret)
	}
	pl.summary = e.readCredSummary(conn, p, pl)
	return pl, nil
}

func (e *Env) readCredSummary(c *connections.Connection, p *readCredProposal, pl *readCredPlan) string {
	var s strings.Builder
	fmt.Fprintf(&s, "  Connection:              %s (%s)\n", c.Alias, c.ID)
	fmt.Fprintf(&s, "  Engine:                  PostgreSQL\n")
	fmt.Fprintf(&s, "  Project / environment:   %s / %s\n", c.Project, c.Environment)
	fmt.Fprintf(&s, "  Target:                  %s:%d %s   (does NOT change; neither do TLS and limits)\n", c.Host, c.Port, c.Database)
	fmt.Fprintf(&s, "  Enabled:                 %v   (does NOT change)\n", c.Enabled)
	fmt.Fprintf(&s, "  Read user:               %s  →  %s\n", c.Read.User, p.ReadUser)
	fmt.Fprintf(&s, "  Read credential:         %s  →  %s\n", pl.oldRef, pl.newRef)
	fmt.Fprintf(&s, "  NEW file:                %s   (root, 0600; the current one is not overwritten)\n", pl.newPath)
	if pl.removeOld {
		fmt.Fprintf(&s, "  Previous material:       %s is REMOVED only after validation (the backup keeps its 0600 copy for rollback)\n", pl.oldPath)
	} else {
		fmt.Fprintf(&s, "  Previous material:       %s is kept (another connection or account references it, or it no longer exists)\n", pl.oldPath)
	}
	if c.Write != nil {
		fmt.Fprintf(&s, "  Write credential:        user %s, credential %s   (does NOT change)\n", c.Write.User, c.Write.Secret)
	} else {
		fmt.Fprintf(&s, "  Write credential:        (none)   (does NOT change)\n")
	}
	fmt.Fprintf(&s, "  You will be asked for:   the new read user's password, twice, without echo\n")
	if pol, err := e.loadPolicy(); err == nil {
		fmt.Fprintf(&s, "  Agent operations:        policy v%d, UNCHANGED: %s\n", pol.Version, strings.Join(pol.grantsOf(c.Alias), " | "))
	}
	fmt.Fprintf(&s, "  This command does NOT:   enable the connection, grant operations, touch PostgreSQL or restart the service\n")
	fmt.Fprintf(&s, "  Service:                 not restarted (only with --restart); LoadCredential is regenerated. A running service keeps the previous credential until it restarts\n")
	return s.String()
}

// readCredDoc devuelve connections.json con credentials.read sustituido en UNA conexión; el resto, sin tocar.
func (e *Env) readCredDoc(alias, user, ref string) ([]byte, error) {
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
	if _, has := creds["read"]; !has {
		return nil, errors.New("the connection does not declare «credentials.read»")
	}
	rb, err := json.Marshal(struct {
		User   string `json:"user"`
		Secret string `json:"secret"`
	}{user, ref})
	if err != nil {
		return nil, err
	}
	creds["read"] = rb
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

// readCredPreserves comprueba que el catálogo nuevo es EXACTAMENTE el anterior salvo credentials.read de la conexión indicada.
func readCredPreserves(oldB, newB []byte, alias, user, ref string) error {
	var o, n map[string]any
	if err := json.Unmarshal(oldB, &o); err != nil {
		return err
	}
	if err := json.Unmarshal(newB, &n); err != nil {
		return err
	}
	var oldRead any
	for _, x := range o["connections"].([]any) {
		if el, _ := x.(map[string]any); el["alias"] == alias {
			cr, _ := el["credentials"].(map[string]any)
			oldRead = cr["read"]
		}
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
		r, _ := cr["read"].(map[string]any)
		if len(r) != 2 || r["user"] != user || r["secret"] != ref {
			return errors.New("verification: credentials.read is not the expected one")
		}
		cr["read"] = oldRead
	}
	if !found {
		return errors.New("verification: the connection is not in the resulting catalog")
	}
	if !reflect.DeepEqual(o, n) {
		return errors.New("verification: the resulting catalog differs from the previous one in more than credentials.read: not applied")
	}
	return nil
}

// ---------- apply ----------

func (e *Env) readCredReview(sha string, pl *readCredPlan, dry bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n══════ REVIEW: READ CREDENTIAL REPLACEMENT ══════\n")
	fmt.Fprintf(&b, "  Kind:                    %s\n", kindReadCred)
	b.WriteString(pl.summary)
	fmt.Fprintf(&b, "  Proposal SHA-256:        %s\n", sha)
	fmt.Fprintf(&b, "  Reported origin:         %s\n", e.origin())
	if dry {
		fmt.Fprintf(&b, "  Planned backup:          %s/<date>-read-credential (includes all of credentials/)\n", e.BackupDir)
		fmt.Fprintf(&b, "  (dry run: no confirmation or password will be asked and nothing will be written)\n")
	}
	fmt.Fprintf(&b, "═════════════════════════════════════════════════════════\n")
	return b.String()
}

// errResidue: la sustitución se aplicó y validó, pero no pudo retirarse el material anterior (la configuración es correcta).
type errResidue struct{ msg string }

func (r errResidue) Error() string { return r.msg }

func (e *Env) readCredApply(file string, restart bool) (err error) {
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
	p, sha, err := parseReadCred(raw)
	if err != nil {
		return err
	}
	au := &adminAudit{Event: "connection.credentials.apply-read", Kind: kindReadCred, Alias: p.Alias, ReadUser: p.ReadUser, Outcome: "denied", ProposalSHA256: sha}
	defer func() {
		var res errResidue
		switch {
		case err == nil:
			au.Outcome = "applied"
		case errors.As(err, &res):
			au.Outcome, au.Error = "applied", err.Error()
		case isCancel(err):
			au.Outcome, au.Error = "cancelled", err.Error()
		default:
			au.Error = err.Error()
		}
		e.logAdmin(au)
	}()
	pl, err := e.planReadCred(p)
	if err != nil {
		return err
	}
	au.Engine, au.Environment, au.PreviousReadUser = pl.conn.Engine, pl.conn.Environment, pl.conn.Read.User
	if e.DryRun { // simulacro fiel: mismas validaciones y mismo camino de escritura, con un valor ficticio, sin escribir
		fmt.Fprint(e.Out, e.readCredReview(sha, pl, true))
		if err = e.readCredWrite(p, pl, "dry-run", false); err != nil {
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
	t.Write(e.readCredReview(sha, pl, false))
	want := p.phrase(sha)
	if err = e.confirmApply(t, want, ""); err != nil {
		return err
	}
	pw, err := askSecret(t, "Password of read user «"+p.ReadUser+"»")
	if err != nil {
		return err
	}
	if pl.conn.Write != nil {
		if wb, rerr := e.read(credDir + "/" + pl.conn.Write.Secret); rerr == nil {
			same := strings.TrimRight(string(wb), "\r\n") == pw
			for i := range wb {
				wb[i] = 0
			}
			if same {
				err = errors.New("read and write must use different credentials")
				return err
			}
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
	err = e.readCredWrite(p, pl, pw, restart)
	if len(sig) > 0 {
		e.logf("warning: a signal was received during the write; it was allowed to finish so as not to leave a half-done state")
	}
	return err
}

// readCredWrite: respaldo → (plan recalculado y comparado) → secreto NUEVO → catálogo → verificación → LoadCredential → [reinicio]
// → SOLO ENTONCES se retira el material anterior.
func (e *Env) readCredWrite(p *readCredProposal, pl *readCredPlan, pw string, restart bool) error {
	fp := pl.fingerprint()
	var cur *readCredPlan
	defer func() { e.RetireCreds = nil }()
	err := e.mutateConfig("read-credential", restart, func() error {
		c, perr := e.planReadCred(p) // el estado pudo cambiar mientras el operador revisaba
		if perr != nil {
			return perr
		}
		if c.fingerprint() != fp {
			return errors.New("the state changed during the review: what was reviewed was not applied (repeat the procedure)")
		}
		cur = c
		e.RetireCreds = []string{c.oldRef} // el drop-in regenerado no debe seguir cargando la credencial anterior
		if err := e.mkdir(credDir, 0700); err != nil {
			return err
		}
		if err := e.writeAtomic(c.newPath, []byte(pw+"\n"), 0600); err != nil {
			return err
		}
		if err := e.fp("rcred-after-secret"); err != nil {
			return err
		}
		if err := e.writeAtomic(pathConns, c.catalog, 0600); err != nil {
			return err
		}
		if err := e.fp("rcred-after-catalog"); err != nil {
			return err
		}
		if !e.DryRun { // la política y la credencial de escritura no se tocan: se comprueba, no se supone
			pb, err := e.read(pathPolicy)
			if err != nil {
				return err
			}
			if s := sha256.Sum256(pb); hex.EncodeToString(s[:]) != c.policySum {
				return errors.New("the policy changed during the operation")
			}
			if c.conn.Write != nil && fileSum(e, credDir+"/"+c.conn.Write.Secret) != c.writeSum {
				return errors.New("the write credential changed during the operation")
			}
		}
		e.step("read credential of %s replaced (user %s → %s; new file 0600; agent operations unchanged)", p.Alias, c.conn.Read.User, p.ReadUser)
		return nil
	})
	if err != nil || e.DryRun {
		if err == nil && e.DryRun {
			e.logf("DRY: the previous material (%s) would be removed after validation", pl.oldPath)
		}
		return err
	}
	// Configuración nueva escrita, validada (y activada si hubo --restart): ahora, y solo ahora, se retira el material anterior.
	if cur.removeOld {
		if rerr := e.retireOldRead(cur); rerr != nil {
			return errResidue{fmt.Sprintf("the replacement was applied and validated, but the previous material %s could NOT be removed: %v (the configuration is correct; remove it by hand or roll back with «rollback --backup»)", cur.oldPath, rerr)}
		}
		e.step("previous credential material removed (%s); the backup keeps its 0600 copy", cur.oldPath)
	}
	return nil
}

// retireOldRead elimina el archivo anterior tras comprobar que NADA lo referencia ya y que es el mismo que se revisó.
func (e *Env) retireOldRead(pl *readCredPlan) error {
	if err := e.fp("rcred-retire"); err != nil {
		return err
	}
	conns, err := e.loadConns()
	if err != nil {
		return err
	}
	for _, c := range conns.Connections {
		users, pems, wallet, wpass := connRefs(c)
		for _, r := range append(append(users, pems...), wallet, wpass) {
			if r == pl.oldRef {
				return fmt.Errorf("still referenced by %q", c.Alias)
			}
		}
	}
	fi, err := os.Lstat(e.P(pl.oldPath))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if fileSum(e, pl.oldPath) != pl.oldSum {
		return errors.New("the file changed since the review")
	}
	return e.remove(pl.oldPath)
}
