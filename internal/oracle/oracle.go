// Package oracle es el CONECTOR ORACLE DE SOLO LECTURA (F5-D de v0.3.0).
//
// Claude Code genera las consultas e interpreta los resultados; este conector, dentro del proceso protegido de Secure
// Executor, es el ÚNICO que recibe la contraseña, abre la conexión y ejecuta, siempre con la credencial de LECTURA,
// resultados acotados y SIN escribir nada. NO existe ninguna escritura Oracle en v0.3.0.
//
// CAPAS DE DEFENSA (de la más fuerte a la más débil; ninguna se considera suficiente por sí sola):
//  1. el rol del motor: antes de cada consulta se comprueba que el usuario técnico solo tiene CREATE SESSION, ningún
//     rol con privilegios de sistema, ningún privilegio de objeto de escritura ni EXECUTE sobre código de usuario
//     (si los tiene, se deniega). El operador debe además asignarle un perfil con CPU_PER_CALL (se avisa si falta);
//  2. SET TRANSACTION READ ONLY como PRIMERA sentencia (BeginTx(ReadOnly) no existe en el controlador). NO es una
//     garantía frente a funciones PRAGMA AUTONOMOUS_TRANSACTION (F5-B): por eso existen 1, 3 y 4;
//  3. el clasificador oraguard (lista blanca) más la comprobación del alcance contra el catálogo REAL de Oracle
//     (tablas/vistas autorizadas, sin sinónimos, sin funciones o paquetes visibles referenciados sin paréntesis);
//  4. tiempos máximos (la cancelación por contexto se complementa con TIMEOUT de socket y un plazo duro propio, porque
//     Oracle puede tardar segundos en atender una cancelación) y límites de filas/bytes aplicados mientras se leen.
//
// Transporte: TCPS con verificación de CA y de nombre (adapter.go). Nunca se vuelve a texto plano en silencio.
package oracle

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/oraguard"
	"example.com/secure-executor/internal/secrets"
)

// Operaciones de lectura del conector (nombres propios del motor; el núcleo traduce las db.* de la política).
const (
	OpTest    connector.Op = "ora.test"
	OpSchemas connector.Op = "ora.schema.list"
	OpTables  connector.Op = "ora.table.list"
	OpColumns connector.Op = "ora.column.list"
	OpQuery   connector.Op = "ora.query"
)

// PolicyOp traduce una operación de política (db.test, ora.query…) a la operación del conector.
func PolicyOp(policyOp string) (connector.Op, bool) {
	switch policyOp {
	case auth.OpDBTest:
		return OpTest, true
	case auth.OpDBSchemaList:
		return OpSchemas, true
	case auth.OpDBTableList:
		return OpTables, true
	case auth.OpDBColumnList:
		return OpColumns, true
	case auth.OpOraQuery:
		return OpQuery, true
	}
	return "", false
}

const (
	// connectTimeout acota la APERTURA de la conexión (TCP, TLS, negociación TNS y autenticación): con un ejecutor lejos
	// de la base son muchos viajes de ida y vuelta y un reenvío TCP suma al menos 1 s; con 5 s fallaba de forma intermitente.
	connectTimeout = 15 * time.Second
	maxConcurrent  = 2
	maxCatalogRows = 500
	maxErrMsg      = 300
	maxArgBytes    = 64 << 10
	maxTables      = 16
	maxIdents      = 150
	hardGrace      = 3 * time.Second
)

// Códigos públicos de error.
const (
	ErrQueryRejected   = "query_rejected"
	ErrScopeDenied     = "object_not_in_scope"
	ErrTargetMismatch  = "target_mismatch"
	ErrRoleNotReadOnly = "role_not_read_only"
	ErrAuthFailed      = "authentication_failed"
	ErrTLSFailed       = "tls_verification_failed"
	ErrTLSUnavailable  = "tls_not_available"
	ErrConnectFailed   = "connect_failed"
	ErrConnectTimeout  = "connect_timeout"
	ErrConnectionLost  = "connection_lost"
	ErrStmtTimeout     = "statement_timeout"
	ErrCanceled        = "canceled"
	ErrBusy            = "connection_busy"
	ErrBadRequest      = "invalid_request"
	ErrCredential      = "credential_unavailable"
	ErrWalletInsecure  = "wallet_insecure_permissions"
	ErrUnsupportedType = "unsupported_type"
	ErrNoWrites        = "oracle_writes_not_supported"
)

// Options configura el conector.
type Options struct {
	Catalog *connections.Catalog
	Store   *connections.Store
	Red     *secrets.Redactor
	Logf    func(format string, a ...any)
	Now     func() time.Time // reloj para validar certificados (pruebas)
}

type Connector struct {
	cat  *connections.Catalog
	st   *connections.Store
	red  *secrets.Redactor
	logf func(string, ...any)
	now  func() time.Time
	mu   sync.Mutex
	sem  map[string]chan struct{}

	hookAfterReadOnly func(context.Context, *sql.Conn) // solo pruebas (nil en producción)
}

var _ connector.Connector = (*Connector)(nil)

func New(o Options) *Connector {
	lf := o.Logf
	if lf == nil {
		lf = func(string, ...any) {}
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	red := o.Red
	if red == nil {
		red = secrets.Default()
	}
	return &Connector{cat: o.Catalog, st: o.Store, red: red, logf: lf, now: now, sem: map[string]chan struct{}{}}
}

// Descriptor: SOLO lecturas. No hay operaciones de escritura Oracle.
func (c *Connector) Descriptor() connector.Descriptor {
	return connector.Descriptor{Engine: "oracle", Label: "Oracle",
		Reads: []connector.Op{OpTest, OpSchemas, OpTables, OpColumns, OpQuery}}
}

func (c *Connector) Classify([]byte) (connector.Op, *connector.Failure) {
	return "", fail(400, ErrNoWrites, "Oracle es de solo lectura en esta versión: no existen escrituras")
}
func (c *Connector) Prepare(context.Context, connector.Target, connector.Secret, []byte) (connector.Prepared, *connector.Failure) {
	return connector.Prepared{}, fail(400, ErrNoWrites, "Oracle es de solo lectura en esta versión: no existen escrituras")
}
func (c *Connector) Execute(context.Context, connector.Target, connector.Secret, connector.Approved) connector.Outcome {
	return connector.Outcome{Result: connector.Failed, Code: ErrNoWrites}
}
func (c *Connector) Verify(context.Context, connector.Target, connector.Secret, connector.Evidence) (connector.Proof, error) {
	return connector.Proof{State: connector.ProofInconclusive}, errors.New(ErrNoWrites)
}

// ---------- resultados ----------

// Column: nombre y tipo del resultado. Type es la CLASE de valor que entrega el controlador (number | text | datetime |
// binary | unknown): el controlador no informa el tipo de columna de Oracle (DatabaseTypeName vacío); para tipos exactos
// de objetos existentes use la operación de columnas (ALL_TAB_COLUMNS).
type Column struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type Limits struct {
	MaxRows            int `json:"maxRows"`
	MaxBytes           int `json:"maxBytes"`
	StatementTimeoutMs int `json:"statementTimeoutMs"`
}

// Result: todos los valores son TEXTO sin conversiones que alteren números o fechas (NUMBER exacto como lo da Oracle,
// fechas ISO-8601, binarios en hexadecimal minúscula); NULL es null.
type Result struct {
	Columns     []Column    `json:"columns"`
	Rows        [][]*string `json:"rows"`
	RowCount    int         `json:"rowCount"`
	Truncated   bool        `json:"truncated"`
	TruncatedBy string      `json:"truncatedBy,omitempty"`
	Redacted    bool        `json:"redacted,omitempty"`
	ElapsedMs   int64       `json:"elapsedMs"`
	Limits      Limits      `json:"limits"`

	bytes  int
	target string // verificación del destino de ESTA lectura (para la auditoría)
}

// VerifiedTarget implementa connector.TargetVerified.
func (r *Result) VerifiedTarget() string { return r.target }

func (r *Result) Metrics() (rows, bytes int, durationMs int64, truncated bool) {
	return r.RowCount, r.bytes, r.ElapsedMs, r.Truncated
}

// Identity resume lo verificado del destino (sin datos del servidor).
type Identity struct {
	Service  string `json:"service"`  // verified | unpinned
	PDB      string `json:"pdb"`      // verified | unpinned
	Instance string `json:"instance"` // verified | unpinned
}

// TestResult es la respuesta de db.test. No incluye host, puerto, usuario ni nombres internos.
type TestResult struct {
	OK            bool     `json:"ok"`
	ServerVersion string   `json:"serverVersion"`
	TLS           string   `json:"tls"` // tcps-verify-full | tcps-wallet | disabled-loopback
	Identity      Identity `json:"identity"`
	TargetCheck   string   `json:"targetCheck"`
	ReadOnlyRole  bool     `json:"readOnlyRole"`
	Warnings      []string `json:"warnings"`
	ElapsedMs     int64    `json:"elapsedMs"`
}

func (r *TestResult) Metrics() (int, int, int64, bool) { return 0, 0, r.ElapsedMs, false }

// VerifiedTarget implementa connector.TargetVerified.
func (r *TestResult) VerifiedTarget() string { return r.TargetCheck }

func fail(status int, tag, msg string) *connector.Failure {
	return &connector.Failure{Status: status, Tag: tag, Msg: msg}
}

func (c *Connector) acquire(id string) (release func(), ok bool) {
	c.mu.Lock()
	ch := c.sem[id]
	if ch == nil {
		ch = make(chan struct{}, maxConcurrent)
		c.sem[id] = ch
	}
	c.mu.Unlock()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, true
	default:
		return nil, false
	}
}

// ---------- lectura ----------

type request struct {
	op     connector.Op
	schema string // OpTables
	owner  string // OpColumns
	table  string
	q      oraguard.Query
	args   []any
	lim    connections.Limits
}

// Read ejecuta una lectura. t.ID es el ID estable de la conexión; key entrega la contraseña de LECTURA.
func (c *Connector) Read(ctx context.Context, t connector.Target, key connector.Secret, req connector.ReadRequest) (connector.ReadResult, *connector.Failure) {
	conn, ok := c.cat.ByID(t.ID)
	if !ok || conn.Engine != connections.Oracle || !conn.Enabled {
		return connector.ReadResult{}, fail(403, "not_authorized", "la identidad no tiene permiso para esta conexión y operación")
	}
	r := request{op: req.Op, lim: conn.Limits}
	switch req.Op {
	case OpTest, OpSchemas:
	case OpTables:
		if s := req.Params["schema"]; s != "" {
			sc := normName(s)
			if !contains(conn.Schemas, sc) && len(conn.Schemas) > 0 || len(conn.Schemas) == 0 && sc != strings.ToUpper(conn.Read.User) {
				return connector.ReadResult{}, fail(403, ErrScopeDenied, "el esquema no está entre los habilitados para esta conexión")
			}
			r.schema = sc
		}
	case OpColumns:
		owner, table, f := splitTable(req.Params["table"], conn)
		if f != nil {
			return connector.ReadResult{}, f
		}
		r.owner, r.table = owner, table
	case OpQuery:
		q, err := oraguard.Check(req.Params["sql"])
		if err != nil {
			v, _ := oraguard.IsViolation(err)
			return connector.ReadResult{}, fail(400, ErrQueryRejected, v.Error())
		}
		args, perr := parseArgs(req.Params["args"], q.Binds)
		if perr != nil {
			return connector.ReadResult{}, perr
		}
		if len(q.Tables) > maxTables || len(q.Idents) > maxIdents {
			return connector.ReadResult{}, fail(400, ErrQueryRejected, "too_complex: demasiadas tablas o identificadores")
		}
		r.q, r.args = q, args
		if v := req.Params["max_rows"]; v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return connector.ReadResult{}, fail(400, ErrBadRequest, "max_rows debe ser un entero ≥ 1")
			}
			if n < r.lim.MaxRows {
				r.lim.MaxRows = n
			}
		}
	default:
		return connector.ReadResult{}, fail(500, "internal_error", "operación de lectura no soportada")
	}
	return c.run(ctx, conn, key, r)
}

type outcome struct {
	body connector.ReadResult
	f    *connector.Failure
}

// run abre la conexión y ejecuta la operación YA VALIDADA con un plazo duro propio.
func (c *Connector) run(ctx context.Context, conn connections.Connection, key connector.Secret, r request) (connector.ReadResult, *connector.Failure) {
	release, ok := c.acquire(conn.ID)
	if !ok {
		return connector.ReadResult{}, fail(429, ErrBusy, "demasiadas consultas simultáneas sobre esta conexión")
	}
	plan, cfg, f := c.plan(conn, key, r.lim)
	if f != nil {
		release()
		return connector.ReadResult{}, f
	}
	budget := time.Duration(r.lim.StatementTimeoutMs)*time.Millisecond + connectTimeout
	wctx, cancel := context.WithTimeout(ctx, budget)
	done := make(chan outcome, 1)
	var connected atomic.Bool // la conexión llegó a abrirse: distingue connect_timeout de statement_timeout
	go func() {
		defer release()
		defer cancel()
		if plan.release != nil {
			defer plan.release()
		}
		res, f := c.exec(wctx, conn, plan, cfg, r, &connected)
		done <- outcome{res, f}
	}()
	select {
	case o := <-done:
		return o.body, o.f
	case <-wctx.Done():
	}
	// la cancelación puede tardar segundos en llegar a Oracle: se espera un plazo acotado y se responde en todo caso
	select {
	case o := <-done:
		if o.f != nil {
			return o.body, o.f
		}
		return o.body, nil
	case <-time.After(hardGrace):
		if errors.Is(ctx.Err(), context.Canceled) {
			return connector.ReadResult{}, fail(499, ErrCanceled, "la consulta fue cancelada")
		}
		if !connected.Load() {
			return connector.ReadResult{}, fail(504, ErrConnectTimeout, "se agotó el tiempo de conexión")
		}
		return connector.ReadResult{}, fail(504, ErrStmtTimeout, "se superó el tiempo máximo de la consulta")
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

var identPartRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_$#]{0,127}$`)

// normName: mayúsculas salvo que vaya entre comillas dobles.
func normName(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return strings.ToUpper(s)
}

// splitTable interpreta «ESQUEMA.TABLA» o «TABLA» (esquema único configurado o esquema del usuario).
func splitTable(s string, conn connections.Connection) (owner, table string, f *connector.Failure) {
	bad := fail(400, ErrBadRequest, "table debe ser ESQUEMA.TABLA (nombres Oracle simples)")
	if s == "" || len(s) > 300 {
		return "", "", bad
	}
	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return "", "", bad
	}
	for _, p := range parts {
		pp := p
		if len(pp) >= 2 && pp[0] == '"' && pp[len(pp)-1] == '"' {
			pp = pp[1 : len(pp)-1]
			if pp == "" || strings.ContainsAny(pp, "\"\x00") {
				return "", "", bad
			}
			continue
		}
		if !identPartRe.MatchString(pp) {
			return "", "", bad
		}
	}
	table = normName(parts[len(parts)-1])
	switch {
	case len(parts) == 2:
		owner = normName(parts[0])
	case len(conn.Schemas) == 1:
		owner = conn.Schemas[0]
	default:
		owner = strings.ToUpper(conn.Read.User)
	}
	own := strings.ToUpper(conn.Read.User)
	if owner != own && !contains(conn.Schemas, owner) {
		return "", "", fail(403, ErrScopeDenied, "el esquema no está entre los habilitados para esta conexión")
	}
	return owner, table, nil
}
