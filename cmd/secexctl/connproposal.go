package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"example.com/secure-executor/internal/awscli"
	"example.com/secure-executor/internal/connections"
)

// Flujo en dos etapas (ADM-002):
//
//	connection propose …  (sin root, sin secretos)  → propuesta canónica con su SHA-256
//	connection apply …    (root, terminal real)     → revisión, frase «APLICAR <alias> <hash8>», secretos sin eco, escritura atómica
//
// La propuesta es un DOCUMENTO DE DATOS: jamás se interpreta como órdenes ni como rutas a leer. El material (CA, certificado y clave
// de cliente, wallet) y todas las contraseñas los teclea el operador en apply; la propuesta solo declara QUÉ material se necesita.
//
// El SHA-256 detecta corrupción o edición accidental del archivo y fija lo que se revisó; NO autentica a su autor (quien pueda
// reescribir el archivo puede recalcular el hash). La garantía es: se aplica exactamente lo que el operador vio en pantalla.

const (
	proposalFormat   = "secure-executor/connection-proposal"
	proposalSchema   = 1
	maxProposalBytes = 16 * 1024
)

type propTLS struct {
	Mode           string `json:"mode,omitempty"`
	CA             bool   `json:"ca,omitempty"`
	ClientCert     bool   `json:"client_cert,omitempty"` // certificado Y clave de cliente (mTLS)
	Wallet         bool   `json:"wallet,omitempty"`
	WalletPassword bool   `json:"wallet_password,omitempty"`
}

type propPin struct {
	SystemIdentifier string `json:"system_identifier,omitempty"`
	PDB              string `json:"pdb,omitempty"`
	Instance         string `json:"instance,omitempty"`
}

type connProposal struct {
	SchemaVersion int            `json:"schema_version"`
	Alias         string         `json:"alias"`
	Engine        string         `json:"engine"`
	Project       string         `json:"project"`
	Environment   string         `json:"environment"`
	Host          string         `json:"host"`
	Port          int            `json:"port"`
	Database      string         `json:"database,omitempty"`
	ServiceName   string         `json:"service_name,omitempty"`
	SID           string         `json:"sid,omitempty"`
	ReadUser      string         `json:"read_user"`
	WriteUser     string         `json:"write_user,omitempty"`
	TLS           *propTLS       `json:"tls,omitempty"`
	Pin           *propPin       `json:"identity_pin,omitempty"`
	Schemas       []string       `json:"schemas,omitempty"`
	Limits        map[string]int `json:"limits,omitempty"`
	// Optional (M1): enable the connection and grant the agent in the same reviewed write, so a launcher can register a
	// connection with one review and one confirmation. Added at the end with omitempty: older proposals keep their hash.
	Enable     bool     `json:"enable,omitempty"`
	GrantAgent []string `json:"grant_agent,omitempty"`
	// GrantIdentity: the agent identity that receives GrantAgent (M2: one identity per project). Empty = the
	// configured worker identity. Part of the proposal, so the reviewed identity is the one that gets the grants.
	GrantIdentity string `json:"grant_identity,omitempty"`
	// AWS (M5): destino de una conexión aws (sin host, puerto ni TLS). read_user es el id de la clave de acceso del usuario
	// IAM del ejecutor; la clave secreta se teclea al aplicar. Al final y con omitempty: las propuestas antiguas conservan su hash.
	AWS *propAWS `json:"aws,omitempty"`
	// Mail: carpetas visibles de una conexión mail (host y port son los del servidor IMAP).
	Mail *propMail `json:"mail,omitempty"`
}

type propMail struct {
	Folders []string `json:"folders"`
}

type propAWS struct {
	Region        string   `json:"region"`
	AccountID     string   `json:"account_id"`
	ReadRoleARN   string   `json:"read_role_arn"`
	WriteRoleARN  string   `json:"write_role_arn,omitempty"`
	AllowedWrites []string `json:"allowed_writes,omitempty"`
	DeployRoleARN string   `json:"deploy_role_arn,omitempty"`
}

type proposalEnvelope struct {
	Format   string          `json:"format"`
	SHA256   string          `json:"sha256"`
	Proposal json.RawMessage `json:"proposal"`
}

var hexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// matPlaceholder marca material que apply sustituye por la ruta tecleada por el operador; nunca sale de la propuesta.
const matPlaceholder = "<material>"

func okText(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) < 0
}

// opts convierte la propuesta en las opciones de «connection add» (sin secretos; el material lleva un marcador).
func (p *connProposal) opts() connAddOpts {
	o := connAddOpts{Alias: p.Alias, Engine: p.Engine, Project: p.Project, Env: p.Environment, Host: p.Host, Port: p.Port,
		Database: p.Database, ServiceName: p.ServiceName, SID: p.SID, ReadUser: p.ReadUser, WriteUser: p.WriteUser,
		Schemas: p.Schemas, Limits: p.Limits, Enable: p.Enable, GrantAgent: p.GrantAgent, GrantIdentity: p.GrantIdentity}
	if a := p.AWS; a != nil {
		o.Region, o.AccountID, o.ReadRoleARN, o.WriteRoleARN, o.AllowedWrites = a.Region, a.AccountID, a.ReadRoleARN, a.WriteRoleARN, a.AllowedWrites
		o.DeployRoleARN = a.DeployRoleARN
	}
	if p.Mail != nil {
		o.Folders = p.Mail.Folders
	}
	if p.Pin != nil {
		o.SysID, o.PDB, o.Instance = p.Pin.SystemIdentifier, p.Pin.PDB, p.Pin.Instance
	}
	if t := p.TLS; t != nil {
		o.TLSMode = t.Mode
		if t.CA {
			o.CAFile = matPlaceholder
		}
		if t.ClientCert {
			o.CertFile, o.KeyFile = matPlaceholder, matPlaceholder
		}
		if t.Wallet {
			o.WalletDir = matPlaceholder
		}
		if t.WalletPassword {
			o.WalletPwFile = matPlaceholder
		}
	}
	return o
}

// validate aplica las MISMAS reglas que «connection add» y el analizador del servidor sobre el catálogo resultante.
func (p *connProposal) validate() error {
	if p.SchemaVersion != proposalSchema {
		return fmt.Errorf("schema_version %d is not supported (this version understands %d)", p.SchemaVersion, proposalSchema)
	}
	for n, v := range map[string]string{"alias": p.Alias, "engine": p.Engine, "project": p.Project, "environment": p.Environment, "host": p.Host,
		"database": p.Database, "service_name": p.ServiceName, "sid": p.SID, "read_user": p.ReadUser, "write_user": p.WriteUser} {
		if !okText(v, 253) {
			return fmt.Errorf("field %s: invalid text (UTF-8, no spaces or control characters, ≤ 253 bytes)", n)
		}
	}
	if p.ReadUser == "" {
		return errors.New("read_user is required")
	}
	if p.Environment == connections.EnvProd {
		return errors.New("production blocked: no production connection is registered until the agent is effectively isolated (PO decision D2); use dev, qa or staging")
	}
	for _, s := range p.Schemas {
		if !okText(s, 128) || s == "" {
			return errors.New("schemas: invalid name")
		}
	}
	if len(p.Schemas) > 64 || len(p.Limits) > 16 {
		return errors.New("too many schemas or limits")
	}
	if p.TLS != nil && p.TLS.Mode != "" && !okText(p.TLS.Mode, 32) {
		return errors.New("invalid tls.mode")
	}
	if p.Pin != nil {
		for _, v := range []string{p.Pin.SystemIdentifier, p.Pin.PDB, p.Pin.Instance} {
			if !okText(v, 128) {
				return errors.New("identity_pin: invalid text")
			}
		}
	}
	if a := p.AWS; a != nil {
		for _, v := range []string{a.Region, a.AccountID, a.ReadRoleARN, a.WriteRoleARN, a.DeployRoleARN} {
			if !okText(v, 600) {
				return errors.New("aws: invalid text")
			}
		}
		if len(a.AllowedWrites) > 64 {
			return errors.New("aws.allowed_writes: too many operations")
		}
		for _, x := range a.AllowedWrites {
			if len(x) > 120 || !utf8.ValidString(x) || strings.IndexFunc(x, unicode.IsControl) >= 0 {
				return errors.New("aws.allowed_writes: invalid text")
			}
		}
	}
	if (p.AWS != nil) != (p.Engine == connections.AWS) {
		return errors.New("the aws block goes with the aws engine, always and only")
	}
	if (p.Mail != nil) != (p.Engine == connections.Mail) {
		return errors.New("the mail block goes with the mail engine, always and only")
	}
	if p.Mail != nil { // before the review: it prints the names
		if _, err := connections.NormalizeFolders(p.Mail.Folders); err != nil {
			return err
		}
	}
	if p.GrantIdentity != "" && (len(p.GrantAgent) == 0 || !identRe.MatchString(p.GrantIdentity)) {
		return errors.New("grant_identity: invalid name or no grant_agent")
	}
	if len(p.GrantAgent) > 0 {
		if err := validOps(p.GrantAgent); err != nil {
			return err
		}
		if _, err := grantOps(p.Engine, p.GrantAgent, p.opts().canWrite(), p.Environment); err != nil {
			return err
		}
		for _, a := range []struct{ auto, prep string }{{"auto", "change"}, {"migrate-auto", "migrate"}} {
			if hasOp(p.GrantAgent, a.auto) && !hasOp(p.GrantAgent, a.prep) {
				return fmt.Errorf("grant_agent: %s requires %s", a.auto, a.prep)
			}
		}
	}
	o := p.opts()
	if err := validateConnShape(o); err != nil {
		return err
	}
	if p.TLS != nil && p.TLS.WalletPassword && !p.TLS.Wallet {
		return errors.New("tls.wallet_password requires tls.wallet")
	}
	if p.TLS != nil && p.TLS.Wallet && p.Engine != connections.Oracle {
		return errors.New("tls.wallet only applies to Oracle")
	}
	// el elemento del catálogo se construye con nombres de referencia y se valida con el analizador del servidor
	nm := connNamesFor(o.Alias)
	el := connElement(o, "conn-0001", nm, o.WalletDir != "", o.WalletPwFile != "")
	eb, err := json.Marshal(el)
	if err != nil {
		return err
	}
	cf := &connsFile{Version: connections.SchemaVersion, Connections: []json.RawMessage{eb}, Extra: map[string]json.RawMessage{}}
	if _, err = cf.bytes(); err != nil {
		return err
	}
	return nil
}

func (p *connProposal) canonical() ([]byte, error) { return json.Marshal(p) }

// encodeProposal devuelve el archivo (envoltorio + bytes canónicos) y el SHA-256 de los bytes canónicos.
func encodeProposal(p *connProposal) (file []byte, sha string, err error) {
	if err = p.validate(); err != nil {
		return nil, "", err
	}
	canon, err := p.canonical()
	if err != nil {
		return nil, "", err
	}
	file, sha = writeEnvelope(proposalFormat, canon)
	return file, sha, nil
}

// writeEnvelope: {"format":F,"sha256":H,"proposal":<canónico>}. H = SHA-256 de los bytes canónicos.
func writeEnvelope(format string, canon []byte) ([]byte, string) {
	h := sha256.Sum256(canon)
	sha := hex.EncodeToString(h[:])
	var b bytes.Buffer
	fmt.Fprintf(&b, `{"format":%q,"sha256":%q,"proposal":`, format, sha)
	b.Write(canon)
	b.WriteString("}\n")
	return b.Bytes(), sha
}

// openEnvelope verifica envoltorio estricto, formato y hash, y devuelve los bytes de la propuesta (los que cubre el hash).
func openEnvelope(b []byte, format string) (json.RawMessage, string, error) {
	var env proposalEnvelope
	if err := strictDecode(b, &env); err != nil {
		return nil, "", fmt.Errorf("malformed proposal or unknown fields: %w", err)
	}
	if env.Format != format {
		return nil, "", errors.New("unrecognized proposal format")
	}
	if !hexRe.MatchString(env.SHA256) {
		return nil, "", errors.New("invalid proposal sha256")
	}
	h := sha256.Sum256(env.Proposal)
	if hex.EncodeToString(h[:]) != env.SHA256 {
		return nil, "", errors.New("the SHA-256 hash does not match: the proposal was altered or is corrupt (not applied)")
	}
	return env.Proposal, env.SHA256, nil
}

// decodeCanonical decodifica de forma estricta y exige que los bytes sean EXACTAMENTE la forma canónica (sin claves duplicadas).
func decodeCanonical(raw json.RawMessage, v any) error {
	if err := strictDecode(raw, v); err != nil {
		return fmt.Errorf("proposal with unknown or invalid fields: %w", err)
	}
	canon, err := json.Marshal(v)
	if err != nil || !bytes.Equal(canon, raw) {
		return errors.New("the proposal is not in canonical form (duplicate keys, different order or spacing): not applied")
	}
	return nil
}

func strictDecode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("extra data after the document")
	}
	return nil
}

// parseProposal verifica formato, hash, esquema y forma canónica. Trabaja SOLO sobre los bytes recibidos.
func parseProposal(b []byte) (*connProposal, string, error) {
	raw, sha, err := openEnvelope(b, proposalFormat)
	if err != nil {
		return nil, "", err
	}
	var p connProposal
	if err := decodeCanonical(raw, &p); err != nil {
		return nil, "", err
	}
	if err := p.validate(); err != nil {
		return nil, "", err
	}
	return &p, sha, nil
}

// ---------- propose ----------

// connPropose genera la propuesta. No requiere root, no lee ni escribe archivos protegidos, no admite contraseñas.
func (e *Env) connPropose(p *connProposal, out string) error {
	p.SchemaVersion = proposalSchema
	file, sha, err := encodeProposal(p)
	if err != nil {
		return err
	}
	if out == "" {
		return errors.New("give --out FILE (the proposal is never printed or silently overwritten)")
	}
	if e.DryRun {
		e.logf("DRY: would write the proposal %s (sha256 %s)", filepath.Base(out), sha)
		return nil
	}
	if err = writeNewFile(out, file); err != nil {
		return err
	}
	e.logf("✓ proposal written to %s (no secrets; the connection will start DISABLED)", out)
	e.logf("  sha256: %s", sha)
	e.logf("  Review it and apply it as root in YOUR terminal:  secure-executor-ctl connection apply --proposal %s", out)
	e.logf("  You will be asked to type:  APPLY %s %s", p.Alias, sha[:8])
	return nil
}

// ---------- apply ----------

func (e *Env) openTerminal() (terminal, error) {
	if e.OpenTerm != nil {
		return e.OpenTerm()
	}
	return openTTY(e.TTYPath)
}

func askSecret(t terminal, label string) (string, error) {
	a, err := t.ReadSecret(label + ": ")
	if err != nil {
		return "", err
	}
	b, err := t.ReadSecret(label + " (again): ")
	if err != nil {
		return "", err
	}
	if a != b {
		return "", fmt.Errorf("%s: the two entries do not match", label)
	}
	return readSecretLine("", strings.NewReader(a))
}

func (p *connProposal) review(sha string, e *Env, dry bool) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	eng := map[string]string{connections.Postgres: "PostgreSQL", connections.Oracle: "Oracle (read only)", connections.AWS: "AWS (AWS CLI with an assumed role)", connections.Mail: "Mail (IMAP, read only)"}[p.Engine]
	w("")
	w("══════ CONNECTION PROPOSAL REVIEW ══════")
	w("  Alias:                 %s", p.Alias)
	w("  Engine:                %s", eng)
	w("  Project / environment: %s / %s", p.Project, p.Environment)
	if a := p.AWS; a != nil {
		w("  Account / region:      %s / %s", a.AccountID, a.Region)
		w("  Access key:            %s   (the secret key is asked for next)", p.ReadUser)
		w("  Read role:             %s", a.ReadRoleARN)
		if a.WriteRoleARN != "" {
			w("  Write role:            %s", a.WriteRoleARN)
			if len(a.AllowedWrites) == 1 && a.AllowedWrites[0] == awscli.AnyWrite {
				w("  Allowed writes:        * = ANY the role permits (never IAM, credentials or the organization)")
			} else {
				w("  Allowed writes:        %s", strings.Join(a.AllowedWrites, ", "))
			}
		} else {
			w("  Write role:            (none)")
		}
		if a.DeployRoleARN != "" {
			w("  Deploy role:           %s   (Terraform: an operator reviews every apply with «ws tf apply»)", a.DeployRoleARN)
		}
		return p.reviewTail(&b, sha, e, dry)
	}
	w("  Target:                %s:%d", p.Host, p.Port)
	if p.Database != "" {
		w("  Database:              %s", p.Database)
	}
	if p.Mail != nil {
		w("  Mailbox folders:       %s   (the agent can read EVERY message in them)", strings.Join(p.Mail.Folders, ", "))
	}
	if p.ServiceName != "" {
		w("  Oracle service:        %s", p.ServiceName)
	}
	if p.SID != "" {
		w("  Oracle SID:            %s", p.SID)
	}
	w("  Read user:             %s", p.ReadUser)
	if p.WriteUser != "" {
		if hasOp(p.GrantAgent, "auto") {
			w("  Write user:            %s", p.WriteUser)
		} else {
			w("  Write user:            %s   (every change needs manual approval by an approver)", p.WriteUser)
		}
	} else {
		w("  Write user:            (none)")
	}
	mode := "engine default (full verification)"
	var mat []string
	if t := p.TLS; t != nil {
		if t.Mode != "" {
			mode = t.Mode
		}
		if t.Mode == connections.TLSDisable {
			mode += "  ⚠ NO ENCRYPTION (local loopback in dev only)"
		}
		if t.CA {
			mat = append(mat, "CA certificate")
		}
		if t.ClientCert {
			mat = append(mat, "client certificate and key (mTLS)")
		}
		if t.Wallet {
			mat = append(mat, "Oracle wallet")
		}
		if t.WalletPassword {
			mat = append(mat, "wallet password")
		}
	}
	w("  TLS:                   %s", mode)
	if len(mat) == 0 {
		w("  TLS material to ask:   (none; system roots)")
	} else {
		w("  TLS material to ask:   %s  (you will give the paths)", strings.Join(mat, ", "))
	}
	if p.Pin != nil {
		w("  Expected identity:     system=%s pdb=%s instance=%s", p.Pin.SystemIdentifier, p.Pin.PDB, p.Pin.Instance)
	}
	if len(p.Schemas) > 0 {
		w("  Allowed schemas:       %s", strings.Join(p.Schemas, ", "))
	}
	return p.reviewTail(&b, sha, e, dry)
}

// reviewTail: límites, estado, permisos y pie de la revisión (comunes a todos los motores).
func (p *connProposal) reviewTail(b *strings.Builder, sha string, e *Env, dry bool) string {
	w := func(f string, a ...any) { fmt.Fprintf(b, f+"\n", a...) }
	if len(p.Limits) > 0 {
		keys := sortedKeys(p.Limits)
		var l []string
		for _, k := range keys {
			l = append(l, fmt.Sprintf("%s=%d", k, p.Limits[k]))
		}
		w("  Limits:                %s", strings.Join(l, ", "))
	}
	if p.Enable {
		w("  Initial state:         ENABLED")
	} else {
		w("  Initial state:         DISABLED (not enabled here)")
	}
	if len(p.GrantAgent) == 0 {
		w("  Agent operations:      NONE (connection_grants and the policy are not touched)")
	} else {
		who := p.GrantIdentity
		if who == "" {
			who = e.Names.Worker
		}
		w("  Agent operations:      %s (identity %s)", strings.Join(p.GrantAgent, ", "), who)
		if hasOp(p.GrantAgent, "auto") || hasOp(p.GrantAgent, "migrate-auto") {
			w("  WARNING:               the agent's writes%s on this connection will RUN AT ONCE, WITHOUT HUMAN APPROVAL",
				map[bool]string{true: " and migrations", false: ""}[hasOp(p.GrantAgent, "migrate-auto")])
		}
	}
	w("  Production:            blocked")
	w("  Proposal SHA-256:      %s", sha)
	w("  Reported origin:       %s", e.origin())
	if dry {
		w("  (dry run: no confirmation or passwords are asked and nothing is written)")
	}
	w("══════════════════════════════════════════════════")
	return b.String()
}

func (e *Env) connAliasFree(alias string) error {
	cf, err := e.loadConnsFile()
	if err != nil && !isNotExist(err) {
		return err
	}
	if err == nil {
		idx, _, ierr := cf.aliasIndex()
		if ierr != nil {
			return ierr
		}
		if _, dup := idx[alias]; dup {
			return fmt.Errorf("the alias %q already exists in the connection catalog (not overwritten)", alias)
		}
	}
	if cat, cerr := e.loadCatalog(); cerr == nil && cat.find(alias) != nil {
		return fmt.Errorf("the alias %q already belongs to a Brevo account", alias)
	}
	return nil
}

// connApply aplica una propuesta con revisión humana interactiva.
func (e *Env) connApply(file string, restart bool, caFile string) (err error) {
	// Vía administrativa DISTINTA de requireAdmin: exige root efectivo, pero no usa SUDO_UID como criterio (solo como contexto).
	if err := e.requireRoot(); err != nil {
		return err
	}
	if file == "" {
		return errors.New("give --proposal FILE")
	}
	raw, err := readSource(file, nil, maxProposalBytes) // UNA sola lectura: todo lo demás usa estos bytes
	if err != nil {
		return err
	}
	p, sha, err := parseProposal(raw)
	if err != nil {
		return err
	}
	au := &adminAudit{Event: "connection.apply", Kind: "connection.add", Outcome: "denied", Alias: p.Alias, Engine: p.Engine, Environment: p.Environment, ProposalSHA256: sha}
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
	if !e.installed() {
		return errors.New("Secure Executor is not installed: run «install» first")
	}
	if err = e.connAliasFree(p.Alias); err != nil {
		return err
	}
	o := p.opts()
	o.Apply = restart
	if e.DryRun { // simulacro fiel: mismas validaciones, sin terminal ni secretos reales y sin escribir
		fmt.Fprint(e.Out, p.review(sha, e, true))
		sec := connSecrets{readPw: "dry-run", pems: map[string][]byte{}}
		nm := connNamesFor(o.Alias)
		if p.WriteUser != "" {
			sec.writePw = "dry-run-w"
		}
		for _, x := range []struct {
			on   bool
			name string
		}{{o.CAFile != "", nm.ca}, {o.CertFile != "", nm.cert}, {o.KeyFile != "", nm.key}} {
			if x.on {
				sec.pems[x.name] = []byte("dry-run")
			}
		}
		if o.WalletDir != "" {
			sec.wallet = map[string][]byte{"cwallet.sso": []byte("dry-run")}
		}
		if o.WalletPwFile != "" {
			sec.walletPw = "dry-run"
		}
		if err = e.connWrite(o, sec); err != nil {
			return err
		}
		e.logf("DRY: preconditions verified; nothing was changed")
		return nil
	}
	if err = e.auditPreflight(); err != nil { // sin auditoría no se aplica nada
		return err
	}
	hardenProcess()
	t, terr := e.openTerminal()
	if terr != nil {
		err = terr
		return err
	}
	defer t.Close()
	t.Write(p.review(sha, e, false))
	want := fmt.Sprintf("APPLY %s %s", p.Alias, sha[:8])
	esc := ""
	if hasOp(p.GrantAgent, "auto") || hasOp(p.GrantAgent, "migrate-auto") {
		esc = "grants execution WITHOUT human approval"
	}
	if err = e.confirmApply(t, want, esc); err != nil {
		return err
	}
	sec := connSecrets{pems: map[string][]byte{}}
	nm := connNamesFor(o.Alias)
	readLabel := "Password of the read user «" + p.ReadUser + "»"
	if p.Engine == connections.AWS {
		readLabel = "AWS secret access key of «" + p.ReadUser + "»"
	}
	if p.Engine == connections.Mail {
		readLabel = "Password of the mailbox «" + p.ReadUser + "» (an app password if it uses 2-step verification)"
	}
	if sec.readPw, err = askSecret(t, readLabel); err != nil {
		return err
	}
	if p.WriteUser != "" {
		if sec.writePw, err = askSecret(t, "Password of the write user «"+p.WriteUser+"»"); err != nil {
			return err
		}
		if sec.writePw == sec.readPw {
			err = errors.New("read and write must use different credentials")
			return err
		}
	}
	if p.TLS != nil {
		for _, x := range []struct {
			on         bool
			prompt     string
			name, kind string
		}{
			{p.TLS.CA, "ABSOLUTE path of the CA certificate (PEM): ", nm.ca, "CA"},
			{p.TLS.ClientCert, "ABSOLUTE path of the client certificate (PEM): ", nm.cert, "client certificate"},
			{p.TLS.ClientCert, "ABSOLUTE path of the client key (PEM): ", nm.key, "client key"},
		} {
			if !x.on {
				continue
			}
			path := caFile // the operator may name the CA file on the command line (--ca-file) instead of typing it
			if x.kind != "CA" || path == "" {
				var rerr error
				if path, rerr = t.ReadLine(x.prompt); rerr != nil {
					err = cancelled("%v", rerr)
					return err
				}
			}
			path = strings.TrimSpace(path)
			if err = safeMaterialPath(path); err != nil {
				return fmt.Errorf("%s: %w", x.kind, err)
			}
			b, rerr := readPEM(path, x.kind)
			if rerr != nil {
				err = rerr
				return err
			}
			sec.pems[x.name] = b
		}
		if p.TLS.Wallet {
			path, rerr := t.ReadLine("ABSOLUTE path of the Oracle wallet directory: ")
			if rerr != nil {
				err = cancelled("%v", rerr)
				return err
			}
			path = strings.TrimSpace(path)
			if err = safeMaterialPath(path); err != nil {
				return fmt.Errorf("wallet: %w", err)
			}
			if sec.wallet, err = readWalletSource(path); err != nil {
				return err
			}
		}
		if p.TLS.WalletPassword {
			if sec.walletPw, err = askSecret(t, "Wallet password"); err != nil {
				return err
			}
		}
	}
	// Se registra la intención ANTES de escribir; la señal no interrumpe la escritura a medias.
	au.Outcome = "started"
	if err = e.auditWrite(au); err != nil {
		au.Outcome = "denied"
		return fmt.Errorf("audit unavailable: nothing is applied: %w", unwrapPath(err))
	}
	au.Outcome = "failed"
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sig)
	err = e.connWrite(o, sec)
	if len(sig) > 0 {
		e.logf("warning: a signal was received during the write; it was allowed to finish so as not to leave a half-done state")
	}
	return err
}
