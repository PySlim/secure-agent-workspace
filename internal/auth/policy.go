package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"

	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
)

// CredentialName es el nombre de la credencial systemd que entrega la política.
const CredentialName = "policy.json"

const MaxPolicyBytes = 64 << 10

const (
	RoleAgent    = "agent"
	RoleApprover = "approver"

	OpList    = "templates.list"
	OpGet     = "templates.get"
	OpCreate  = "templates.create" // preparar (no ejecuta)
	OpUpdate  = "templates.update" // preparar (no ejecuta)
	OpApprove = "operations.approve"
)

// Operaciones de conexiones (política v2). pg.* solo en PostgreSQL, ora.* solo en Oracle; db.* en ambos.
// Las operaciones *.change.prepare son de ESCRITURA: solo preparan (la ejecución exige aprobación humana).
const (
	OpDBTest       = "db.test"
	OpDBSchemaList = "db.schema.list"
	OpDBTableList  = "db.table.list"
	OpDBColumnList = "db.column.list"
	OpPGQuery      = "pg.query"
	OpPGChange     = "pg.change.prepare"
	// OpPGAuto: las escrituras que el agente PREPARA sobre esta conexión se ejecutan sin aprobación humana (aprobación
	// automática por política). Exige pg.change.prepare en el mismo permiso y una conexión que no sea de producción.
	OpPGAuto = "pg.change.auto"
	// OpPGMigrate: preparar MIGRACIONES (script SQL con DDL, en una transacción, con la credencial de escritura).
	// OpPGMigrateAuto: ejecutarlas sin aprobación humana. Mismas reglas que pg.change.auto (exige la de preparar; nunca prod).
	OpPGMigrate     = "pg.migrate.prepare"
	OpPGMigrateAuto = "pg.migrate.auto"
	OpOraQuery      = "ora.query"
	OpOraChange     = "ora.change.prepare"
	// Motor aws: aws.call ejecuta una LECTURA permitida de la AWS CLI con el rol de lectura; aws.change.prepare
	// PREPARA una escritura de la lista de la conexión (se ejecuta con el rol de escritura tras la aprobación);
	// aws.change.auto la ejecuta sin aprobación humana (exige la de preparar; nunca producción).
	OpAWSCall   = "aws.call"
	OpAWSChange = "aws.change.prepare"
	OpAWSAuto   = "aws.change.auto"
	// OpAWSTF: preparar un cambio de infraestructura con Terraform (nivel 2). Nunca tiene aprobación automática: el
	// operador lo planifica y lo aplica desde el host («ws tf apply»), con el rol de despliegue de la conexión.
	OpAWSTF = "aws.tf.prepare"
	// Motor mail: lecturas de un buzón por IMAP, solo en las carpetas de la conexión.
	OpMailFolders = "mail.folder.list"
	OpMailSearch  = "mail.search"
	OpMailGet     = "mail.get"
)

// dbEngines: motor "db" = las bases de datos (PostgreSQL y Oracle), no aws.
const dbEngines = "db"

// connOps: operaciones que un agente puede recibir sobre una conexión → motor al que aplican (dbEngines = las
// dos bases de datos).
var connOps = map[string]string{
	OpDBTest: dbEngines, OpDBSchemaList: dbEngines, OpDBTableList: dbEngines, OpDBColumnList: dbEngines,
	OpAWSCall: connections.AWS, OpAWSChange: connections.AWS, OpAWSAuto: connections.AWS, OpAWSTF: connections.AWS,
	OpPGQuery: connections.Postgres, OpPGChange: connections.Postgres, OpPGAuto: connections.Postgres,
	OpPGMigrate: connections.Postgres, OpPGMigrateAuto: connections.Postgres,
	OpOraQuery: connections.Oracle, OpOraChange: connections.Oracle,
	OpMailFolders: connections.Mail, OpMailSearch: connections.Mail, OpMailGet: connections.Mail,
}

// IsConnWriteOp informa si la operación es de escritura sobre una conexión.
func IsConnWriteOp(op string) bool {
	return op == OpPGChange || op == OpOraChange || op == OpPGAuto || op == OpPGMigrate || op == OpPGMigrateAuto ||
		op == OpAWSChange || op == OpAWSAuto || op == OpAWSTF
}

// OpEngineMatches informa si una operación de conexión corresponde al motor dado.
func OpEngineMatches(op, engine string) bool {
	eng, ok := connOps[op]
	if !ok {
		return false
	}
	if eng == dbEngines {
		return engine == connections.Postgres || engine == connections.Oracle
	}
	return eng == engine
}

// AutoOpOf devuelve la operación de aprobación automática que corresponde a una operación de preparar ("" si no hay).
func AutoOpOf(prepare string) string {
	switch prepare {
	case OpPGChange:
		return OpPGAuto
	case OpPGMigrate:
		return OpPGMigrateAuto
	case OpAWSChange:
		return OpAWSAuto
	}
	return ""
}

// PrepareOpOf es la inversa de AutoOpOf.
func PrepareOpOf(auto string) string {
	switch auto {
	case OpPGAuto:
		return OpPGChange
	case OpPGMigrateAuto:
		return OpPGMigrate
	case OpAWSAuto:
		return OpAWSChange
	}
	return ""
}

var agentOps = map[string]bool{OpList: true, OpGet: true, OpCreate: true, OpUpdate: true}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

type Identity struct {
	Name string
	UID  uint32
	Role string
}

type Grant struct {
	Identity   string   `json:"identity"`
	Account    string   `json:"account"`
	Operations []string `json:"operations"`
}

// Limits acota recursos. Valores por defecto en Parse.
type Limits struct {
	PendingTTLSeconds     int `json:"pending_ttl_seconds"`
	MaxPendingPerIdentity int `json:"max_pending_per_identity"`
	MaxPendingTotal       int `json:"max_pending_total"`
	PreparePerMinute      int `json:"prepare_per_minute"`
	RetentionHours        int `json:"retention_hours"`
}

type rawIdentity struct {
	Name string  `json:"name"`
	UID  *uint32 `json:"uid"`
	Role string  `json:"role"`
}

// ConnGrant es un permiso sobre una CONEXIÓN de base de datos (política v2). Se concede por alias
// exacto y operación; nunca por proyecto, ambiente ni comodín, y no hereda permisos de cuentas Brevo.
type ConnGrant struct {
	Identity   string   `json:"identity"`
	Connection string   `json:"connection"`
	Operations []string `json:"operations"`
}

type rawPolicy struct {
	Version          int           `json:"version"`
	Identities       []rawIdentity `json:"identities"`
	Grants           []Grant       `json:"grants"`
	ConnectionGrants *[]ConnGrant  `json:"connection_grants"`
	Limits           *Limits       `json:"limits"`
}

type Policy struct {
	Version     int // 1 o 2
	Identities  []Identity
	Grants      []Grant
	ConnGrants  []ConnGrant // solo v2
	Limits      Limits
	byUID       map[uint32]Identity
	connAllowed map[uint32]map[string]map[string]bool
	// grants[uid][alias] = operaciones
	allowed map[uint32]map[string]map[string]bool
}

func defaults(l Limits) Limits {
	if l.PendingTTLSeconds == 0 {
		l.PendingTTLSeconds = 900
	}
	if l.MaxPendingPerIdentity == 0 {
		l.MaxPendingPerIdentity = 10
	}
	if l.MaxPendingTotal == 0 {
		l.MaxPendingTotal = 100
	}
	if l.PreparePerMinute == 0 {
		l.PreparePerMinute = 10
	}
	if l.RetentionHours == 0 {
		l.RetentionHours = 168
	}
	return l
}

// Empty es la política de denegación total (sin identidades).
func Empty() *Policy {
	p, _ := build(nil, nil, Limits{})
	return p
}

func build(ids []Identity, grants []Grant, l Limits) (*Policy, error) {
	p := &Policy{Version: 1, Identities: ids, Grants: grants, Limits: defaults(l), byUID: map[uint32]Identity{}, allowed: map[uint32]map[string]map[string]bool{},
		connAllowed: map[uint32]map[string]map[string]bool{}}
	names := map[string]Identity{}
	for _, i := range ids {
		p.byUID[i.UID] = i
		names[i.Name] = i
	}
	for _, g := range grants {
		i := names[g.Identity]
		if p.allowed[i.UID] == nil {
			p.allowed[i.UID] = map[string]map[string]bool{}
		}
		m := map[string]bool{}
		for _, o := range g.Operations {
			m[o] = true
		}
		p.allowed[i.UID][g.Account] = m
	}
	return p, nil
}

// Parse valida estrictamente la política (denegación por defecto: lo no listado se niega).
func Parse(data []byte) (*Policy, error) {
	if len(data) > MaxPolicyBytes {
		return nil, fmt.Errorf("política supera %d bytes", MaxPolicyBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw rawPolicy
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("política JSON inválida: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("política JSON inválida: datos tras el documento")
	}
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if raw.Version != 1 && raw.Version != 2 {
		bad("version %d no soportada (se espera 1 o 2)", raw.Version)
	}
	if raw.Version == 1 && raw.ConnectionGrants != nil {
		bad("«connection_grants» requiere version 2 (una política v1 no concede permisos sobre conexiones)")
	}
	if len(raw.Identities) > 32 {
		bad("más de 32 identidades")
	}
	var ids []Identity
	names, uids := map[string]string{}, map[uint32]string{}
	for i, r := range raw.Identities {
		w := fmt.Sprintf("identidades[%d]", i)
		if !nameRe.MatchString(r.Name) {
			bad("%s: nombre %q no válido (%s)", w, r.Name, nameRe.String())
		}
		if r.Role != RoleAgent && r.Role != RoleApprover {
			bad("%s: role %q no válido (agent|approver)", w, r.Role)
		}
		if r.UID == nil {
			bad("%s: falta uid numérico", w)
			continue
		}
		if prev, dup := names[r.Name]; dup {
			bad("%s: nombre %q duplicado (%s)", w, r.Name, prev)
		}
		if prev, dup := uids[*r.UID]; dup {
			bad("%s: uid %d ya asignado a %q; agente y aprobador deben ser identidades distintas", w, *r.UID, prev)
		}
		names[r.Name], uids[*r.UID] = w, w
		ids = append(ids, Identity{Name: r.Name, UID: *r.UID, Role: r.Role})
	}
	byName := map[string]Identity{}
	for _, i := range ids {
		byName[i.Name] = i
	}
	seen := map[string]bool{}
	for i, g := range raw.Grants {
		w := fmt.Sprintf("permisos[%d]", i)
		id, ok := byName[g.Identity]
		if !ok {
			bad("%s: identidad %q no declarada", w, g.Identity)
			continue
		}
		if err := config.ValidateAlias(g.Account); err != nil {
			bad("%s: %v (no se admiten comodines)", w, err)
		}
		if k := g.Identity + "/" + g.Account; seen[k] {
			bad("%s: permiso duplicado para %s", w, k)
		} else {
			seen[k] = true
		}
		if len(g.Operations) == 0 {
			bad("%s: sin operaciones", w)
		}
		ops := map[string]bool{}
		for _, o := range g.Operations {
			if ops[o] {
				bad("%s: operación %q repetida", w, o)
			}
			ops[o] = true
			switch {
			case id.Role == RoleAgent && !agentOps[o]:
				bad("%s: un agente solo admite templates.list/get/create/update, no %q", w, o)
			case id.Role == RoleApprover && o != OpApprove:
				bad("%s: un aprobador solo admite %s (separación de funciones), no %q", w, OpApprove, o)
			}
		}
	}
	var cgrants []ConnGrant
	if raw.ConnectionGrants != nil {
		cgrants = *raw.ConnectionGrants
	}
	cseen := map[string]bool{}
	for i, g := range cgrants {
		w := fmt.Sprintf("permisos_conexion[%d]", i)
		id, ok := byName[g.Identity]
		if !ok {
			bad("%s: identidad %q no declarada", w, g.Identity)
			continue
		}
		if err := config.ValidateAlias(g.Connection); err != nil {
			bad("%s: %v (no se admiten comodines, proyectos ni ambientes: solo el alias exacto)", w, err)
		}
		if k := g.Identity + "/" + g.Connection; cseen[k] {
			bad("%s: permiso duplicado para %s", w, k)
		} else {
			cseen[k] = true
		}
		if len(g.Operations) == 0 {
			bad("%s: sin operaciones", w)
		}
		ops := map[string]bool{}
		for _, o := range g.Operations {
			if ops[o] {
				bad("%s: operación %q repetida", w, o)
			}
			ops[o] = true
			_, known := connOps[o]
			switch {
			case id.Role == RoleApprover && o != OpApprove:
				bad("%s: un aprobador solo admite %s (separación de funciones), no %q", w, OpApprove, o)
			case id.Role == RoleAgent && !known:
				bad("%s: operación %q no válida para un agente sobre una conexión", w, o)
			}
		}
		for _, a := range []string{OpPGAuto, OpPGMigrateAuto, OpAWSAuto} {
			if ops[a] && !ops[PrepareOpOf(a)] {
				bad("%s: %s exige %s en el mismo permiso", w, a, PrepareOpOf(a))
			}
		}
	}
	l := Limits{}
	if raw.Limits != nil {
		l = *raw.Limits
	}
	rng := func(name string, v, lo, hi int) {
		if v != 0 && (v < lo || v > hi) {
			bad("limits.%s fuera de rango [%d,%d]", name, lo, hi)
		}
	}
	rng("pending_ttl_seconds", l.PendingTTLSeconds, 60, 86400)
	rng("max_pending_per_identity", l.MaxPendingPerIdentity, 1, 100)
	rng("max_pending_total", l.MaxPendingTotal, 1, 1000)
	rng("prepare_per_minute", l.PreparePerMinute, 1, 60)
	rng("retention_hours", l.RetentionHours, 1, 8760)
	if len(errs) > 0 {
		return nil, fmt.Errorf("política inválida: %w", errors.Join(errs...))
	}
	p, err := build(ids, raw.Grants, l)
	if err != nil {
		return nil, err
	}
	p.Version, p.ConnGrants = raw.Version, cgrants
	for _, g := range cgrants {
		i := byName[g.Identity]
		if p.connAllowed[i.UID] == nil {
			p.connAllowed[i.UID] = map[string]map[string]bool{}
		}
		m := map[string]bool{}
		for _, o := range g.Operations {
			m[o] = true
		}
		p.connAllowed[i.UID][g.Connection] = m
	}
	return p, nil
}

// CheckCatalog verifica que todo permiso apunte a una cuenta existente (error crítico si no).
func (p *Policy) CheckCatalog(cat *config.Catalog) error {
	var errs []error
	for _, g := range p.Grants {
		if _, ok := cat.ByAlias(g.Account); !ok {
			errs = append(errs, fmt.Errorf("permiso de %q: la cuenta %q no existe en el catálogo", g.Identity, g.Account))
		}
	}
	return errors.Join(errs...)
}

// Identity busca por UID verificado por el SO.
func (p *Policy) Identity(uid uint32) (Identity, bool) {
	i, ok := p.byUID[uid]
	return i, ok
}

// Allowed aplica denegación por defecto: solo true si existe un permiso explícito.
func (p *Policy) Allowed(uid uint32, alias, op string) bool {
	return p.allowed[uid][alias][op]
}

// HasAnyOnAccount indica si la identidad tiene algún permiso sobre la cuenta.
func (p *Policy) HasAnyOnAccount(uid uint32, alias string) bool {
	return len(p.allowed[uid][alias]) > 0
}

// AccountsFor devuelve los alias sobre los que el UID tiene algún permiso, ordenados.
func (p *Policy) AccountsFor(uid uint32) []string {
	var out []string
	for a, ops := range p.allowed[uid] {
		if len(ops) > 0 {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

// HasApprovers indica si existe al menos un aprobador con permisos.
func (p *Policy) HasApprovers() bool {
	for _, i := range p.Identities {
		if i.Role == RoleApprover && len(p.allowed[i.UID]) > 0 {
			return true
		}
	}
	return false
}

// ---------- permisos sobre conexiones (v2) ----------

// AutoApproved: ¿se ejecutan sin aprobación humana las operaciones `prepare` (pg.change.prepare o pg.migrate.prepare)
// que esta identidad prepara sobre la conexión?
func (p *Policy) AutoApproved(uid uint32, alias, prepare string) bool {
	a := AutoOpOf(prepare)
	return a != "" && p.connAllowed[uid][alias][a] && p.connAllowed[uid][alias][prepare]
}

// AllowedConn: ¿puede la identidad (UID) ejecutar la operación sobre esa conexión? Denegación por
// defecto; los permisos sobre cuentas Brevo no cuentan y viceversa.
func (p *Policy) AllowedConn(uid uint32, alias, op string) bool {
	return p.connAllowed[uid][alias][op]
}

// HasAnyOnConn: ¿tiene la identidad algún permiso sobre la conexión?
func (p *Policy) HasAnyOnConn(uid uint32, alias string) bool {
	return len(p.connAllowed[uid][alias]) > 0
}

// ConnectionsFor devuelve los alias de conexión con algún permiso para el UID, ordenados.
func (p *Policy) ConnectionsFor(uid uint32) []string {
	var out []string
	for a, ops := range p.connAllowed[uid] {
		if len(ops) > 0 {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

// ConnOps devuelve las operaciones concedidas al UID sobre la conexión, ordenadas.
func (p *Policy) ConnOps(uid uint32, alias string) []string {
	var out []string
	for o, ok := range p.connAllowed[uid][alias] {
		if ok {
			out = append(out, o)
		}
	}
	sort.Strings(out)
	return out
}

// HasConnApprovers: ¿existe algún aprobador con permiso sobre alguna conexión? (independiente de
// HasApprovers, que solo mira cuentas Brevo: un aprobador de conexiones no habilita escrituras Brevo).
func (p *Policy) HasConnApprovers() bool {
	for _, i := range p.Identities {
		if i.Role == RoleApprover && len(p.connAllowed[i.UID]) > 0 {
			return true
		}
	}
	return false
}

// CheckConnections cruza la política con el catálogo de conexiones y con el de cuentas:
//   - cada permiso nombra una conexión existente;
//   - la operación corresponde al motor de la conexión (pg.* ↔ postgresql, ora.* ↔ oracle);
//   - una operación de escritura exige que la conexión TENGA credencial de escritura y que NO sea de
//     producción (v0.3.0 no habilita escrituras en producción);
//   - los alias de conexión no coinciden con los de cuentas (sin ambigüedad ni herencia de permisos).
func (p *Policy) CheckConnections(conns *connections.Catalog, accts *config.Catalog) error {
	var errs []error
	if conns == nil {
		conns = &connections.Catalog{}
	}
	if len(p.ConnGrants) > 0 && !conns.Present {
		errs = append(errs, errors.New("la política concede permisos sobre conexiones pero no existe connections.json"))
	}
	for _, g := range p.ConnGrants {
		c, ok := conns.ByAlias(g.Connection)
		if !ok {
			errs = append(errs, fmt.Errorf("permiso de %q: la conexión %q no existe en el catálogo de conexiones", g.Identity, g.Connection))
			continue
		}
		for _, o := range g.Operations {
			if o == OpApprove {
				continue
			}
			if !OpEngineMatches(o, c.Engine) {
				errs = append(errs, fmt.Errorf("permiso de %q sobre %q: la operación %s no corresponde al motor %s", g.Identity, g.Connection, o, c.Engine))
			}
			if o == OpAWSTF && !c.AWS.AllowsTerraform() {
				errs = append(errs, fmt.Errorf("permiso de %q sobre %q: %s exige aws.deploy_role_arn en la conexión", g.Identity, g.Connection, o))
			}
			if (o == OpAWSChange || o == OpAWSAuto) && (c.AWS == nil || c.AWS.WriteRoleARN == "" || len(c.AWS.AllowedWrites) == 0) {
				errs = append(errs, fmt.Errorf("permiso de %q sobre %q: %s exige aws.write_role_arn y aws.allowed_writes en la conexión", g.Identity, g.Connection, o))
			}
			if IsConnWriteOp(o) {
				if !c.CanWrite() {
					errs = append(errs, fmt.Errorf("permiso de %q sobre %q: %s exige credencial de escritura y la conexión no la tiene", g.Identity, g.Connection, o))
				}
				if c.Environment == connections.EnvProd {
					errs = append(errs, fmt.Errorf("permiso de %q sobre %q: v0.3.0 no admite escrituras en producción", g.Identity, g.Connection))
				}
			}
		}
	}
	if accts != nil {
		if err := conns.CheckAccounts(accts); err != nil {
			errs = append(errs, err)
		}
		for _, g := range p.Grants { // un permiso de cuenta Brevo no puede nombrar una conexión
			if _, isConn := conns.ByAlias(g.Account); isConn {
				errs = append(errs, fmt.Errorf("permiso de %q: %q es una conexión, no una cuenta Brevo", g.Identity, g.Account))
			}
		}
	}
	return errors.Join(errs...)
}
