// Package postgres es el CONECTOR PostgreSQL DE SOLO LECTURA (F3 de v0.3.0).
//
// Claude Code genera las consultas e interpreta los resultados; este conector, dentro del proceso
// protegido de Secure Executor, es el ÚNICO que recibe la contraseña, abre la conexión y ejecuta,
// siempre con la credencial de LECTURA, resultados acotados y sin escribir nada.
//
// CAPAS DE DEFENSA (de la más fuerte a la más débil; ninguna se considera suficiente por sí sola):
//  1. el rol del motor: antes de cada consulta se comprueba que NO sea superusuario ni tenga atributos o
//     roles peligrosos ni privilegios de escritura sobre ninguna relación (si los tiene, se deniega);
//  2. transacción READ ONLY impuesta por el conector (+ default_transaction_read_only=on);
//  3. protocolo EXTENDIDO con una sentencia por Parse (nunca el protocolo simple) y cursor
//     (DECLARE … CURSOR rechaza las CTE con escritura): el servidor solo produce las filas que se piden;
//  4. tiempos máximos (statement_timeout, lock_timeout, idle_in_transaction) y cancelación por contexto;
//  5. límites de filas y de bytes aplicados mientras se leen;
//  6. el clasificador SQL (internal/sqlguard): conservador, SECUNDARIO.
//
// Transporte: TLS con verificación completa por defecto; sin cifrado solo para un host de bucle local
// en ambiente dev y con declaración explícita en el catálogo. Nunca se vuelve a texto plano en silencio.
//
// Entorno: se IGNORAN por completo las variables PG*, ~/.pgpass y los archivos de servicio: todos los
// parámetros de conexión se fijan explícitamente desde el catálogo.
package postgres

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/secrets"
	"example.com/secure-executor/internal/sqlguard"
)

// Operaciones de lectura que implementa este conector.
const (
	OpTest    = auth.OpDBTest
	OpSchemas = auth.OpDBSchemaList
	OpTables  = auth.OpDBTableList
	OpColumns = auth.OpDBColumnList
	OpQuery   = auth.OpPGQuery
)

const (
	// connectTimeout cubre TODA la conexión (DNS, TCP, TLS y autenticación SCRAM): con un ejecutor lejos de la base
	// (p. ej. un portátil y RDS en otra región) son 7-8 viajes de ida y vuelta, y un reenvío TCP suma al menos 1 s;
	// con 5 s las conexiones fallaban de forma intermitente.
	connectTimeout   = 15 * time.Second
	maxConcurrent    = 2   // consultas simultáneas por conexión
	fetchBatch       = 200 // filas por FETCH
	maxCatalogRows   = 500 // listados de catálogo
	maxErrMsg        = 300
	maxArgBytes      = 64 << 10
	cursorName       = "secex_c"
	minServerVersion = 120000
)

// Códigos públicos de error.
const (
	ErrQueryRejected   = "query_rejected"
	ErrTargetMismatch  = "target_mismatch"
	ErrRoleNotReadOnly = "role_not_read_only"
	ErrAuthFailed      = "authentication_failed"
	ErrTLSFailed       = "tls_verification_failed"
	ErrTLSUnavailable  = "tls_not_available"
	ErrConnectFailed   = "connect_failed"
	ErrConnectTimeout  = "connect_timeout"
	ErrConnectionLost  = "connection_lost"
	ErrStmtTimeout     = "statement_timeout"
	ErrLockTimeout     = "lock_timeout"
	ErrCanceled        = "canceled"
	ErrBusy            = "connection_busy"
	ErrPinUnverifiable = "identity_pin_unverifiable"
	ErrUnsupported     = "unsupported_server"
	ErrBadRequest      = "invalid_request"
	ErrSchemaDenied    = "schema_not_allowed"
	ErrCredential      = "credential_unavailable"
)

// Options configura el conector.
type Options struct {
	Catalog *connections.Catalog
	Store   *connections.Store // lector de la CA (la contraseña la entrega el núcleo mediante Secret)
	Red     *secrets.Redactor
	Logf    func(format string, a ...any)
	// Now fija el reloj usado para validar certificados (pruebas). Por defecto, el reloj real.
	Now func() time.Time
}

type Connector struct {
	cat  *connections.Catalog
	st   *connections.Store
	red  *secrets.Redactor
	logf func(string, ...any)
	now  func() time.Time
	mu   sync.Mutex
	sem  map[string]chan struct{}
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
	return &Connector{cat: o.Catalog, st: o.Store, red: o.Red, logf: lf, now: now, sem: map[string]chan struct{}{}}
}

// Descriptor: lecturas inmediatas y UNA escritura que solo se PREPARA (la ejecuta el núcleo tras la aprobación humana).
func (c *Connector) Descriptor() connector.Descriptor {
	return connector.Descriptor{Engine: "postgresql", Label: "PostgreSQL",
		Reads:  []connector.Op{OpTest, OpSchemas, OpTables, OpColumns, OpQuery},
		Writes: []connector.Op{auth.OpPGChange}}
}

// ---------- resultados ----------

// Column describe una columna del resultado: nombre y tipo reales de PostgreSQL.
type Column struct {
	Name string `json:"name"`
	Type string `json:"type"`
	OID  uint32 `json:"typeOid"`
}

// Limits son los límites efectivos aplicados (se devuelven para que el agente sepa qué se le aplicó).
type Limits struct {
	MaxRows            int `json:"maxRows"`
	MaxBytes           int `json:"maxBytes"`
	StatementTimeoutMs int `json:"statementTimeoutMs"`
}

// Result es una respuesta de lectura. Todos los valores son TEXTO tal como lo devuelve PostgreSQL
// (sin conversiones de números, fechas ni binarios; bytea en hexadecimal «\x…»); NULL es null.
type Result struct {
	Columns     []Column    `json:"columns"`
	Rows        [][]*string `json:"rows"`
	RowCount    int         `json:"rowCount"`
	Truncated   bool        `json:"truncated"`
	TruncatedBy string      `json:"truncatedBy,omitempty"`
	Redacted    bool        `json:"redacted,omitempty"`
	ElapsedMs   int64       `json:"elapsedMs"`
	Limits      Limits      `json:"limits"`

	bytes int
}

// Metrics implementa connector.Measured: metadatos para la auditoría (nunca filas).
func (r *Result) Metrics() (rows, bytes int, durationMs int64, truncated bool) {
	return r.RowCount, r.bytes, r.ElapsedMs, r.Truncated
}

// TestResult es la respuesta de db.test. NO incluye base de datos, usuario, host ni puerto: el agente identifica la
// conexión por su alias y no necesita (ni recibe) los datos del destino.
type TestResult struct {
	OK            bool     `json:"ok"`
	ServerVersion string   `json:"serverVersion"`
	TLS           string   `json:"tls"` // verify-full | disabled-loopback
	TargetCheck   string   `json:"targetCheck"`
	ReadOnlyRole  bool     `json:"readOnlyRole"`
	Warnings      []string `json:"warnings"`
	ElapsedMs     int64    `json:"elapsedMs"`
}

func (r *TestResult) Metrics() (int, int, int64, bool) { return 0, 0, r.ElapsedMs, false }

// ---------- lectura ----------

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

func fail(status int, tag, msg string) *connector.Failure {
	return &connector.Failure{Status: status, Tag: tag, Msg: msg}
}

// Read ejecuta una lectura. t.ID es el ID estable de la conexión; key entrega la contraseña de LECTURA.
func (c *Connector) Read(ctx context.Context, t connector.Target, key connector.Secret, req connector.ReadRequest) (connector.ReadResult, *connector.Failure) {
	conn, ok := c.cat.ByID(t.ID)
	if !ok || conn.Engine != connections.Postgres || !conn.Enabled {
		return connector.ReadResult{}, fail(403, "not_authorized", "la identidad no tiene permiso para esta conexión y operación")
	}
	lim := conn.Limits
	var sql string
	var args []any
	switch req.Op {
	case OpTest, OpSchemas:
	case OpTables:
		if s := req.Params["schema"]; s != "" && !contains(conn.Schemas, s) {
			return connector.ReadResult{}, fail(403, ErrSchemaDenied, "el esquema no está entre los habilitados para esta conexión")
		}
	case OpColumns:
		if _, _, err := splitTable(req.Params["table"], conn.Schemas); err != nil {
			return connector.ReadResult{}, err
		}
	case OpQuery:
		sql = req.Params["sql"]
		if rs, err := sqlguard.Check(sql); err != nil {
			v, _ := sqlguard.IsViolation(err)
			return connector.ReadResult{}, fail(400, ErrQueryRejected, v.Error())
		} else {
			var perr *connector.Failure
			if args, perr = parseArgs(req.Params["args"], rs.ParamCount); perr != nil {
				return connector.ReadResult{}, perr
			}
			sql = rs.SQL
		}
		if v := req.Params["max_rows"]; v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return connector.ReadResult{}, fail(400, ErrBadRequest, "max_rows debe ser un entero ≥ 1")
			}
			if n < lim.MaxRows { // solo se puede REDUCIR el límite de la conexión
				lim.MaxRows = n
			}
		}
	default:
		return connector.ReadResult{}, fail(500, "internal_error", "operación de lectura no soportada")
	}
	return c.run(ctx, conn, key, lim, req, sql, args)
}

// run abre la conexión, la transacción de SOLO LECTURA y ejecuta la operación YA VALIDADA. Separado de Read para que las
// pruebas puedan ejercitar las capas del MOTOR sin pasar por el clasificador.
func (c *Connector) run(ctx context.Context, conn connections.Connection, key connector.Secret, lim connections.Limits, req connector.ReadRequest, sql string, args []any) (connector.ReadResult, *connector.Failure) {
	release, ok := c.acquire(conn.ID)
	if !ok {
		return connector.ReadResult{}, fail(429, ErrBusy, "demasiadas consultas simultáneas sobre esta conexión")
	}
	defer release()

	start := time.Now()
	budget := time.Duration(lim.StatementTimeoutMs)*time.Millisecond + connectTimeout + 3*time.Second
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	pc, f := c.connect(ctx, conn, key, lim)
	if f != nil {
		return connector.ReadResult{}, f
	}
	defer func() {
		cc, cf := context.WithTimeout(context.Background(), 2*time.Second)
		defer cf()
		_ = pc.Close(cc)
	}()
	tx, err := pc.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return connector.ReadResult{}, c.classify(err)
	}
	defer func() {
		cc, cf := context.WithTimeout(context.Background(), 2*time.Second)
		defer cf()
		_ = tx.Rollback(cc) // las lecturas nunca se confirman
	}()
	ti, f := c.guard(ctx, tx, conn)
	if f != nil {
		return connector.ReadResult{}, f
	}
	ti.ElapsedMs = time.Since(start).Milliseconds()

	var res *Result
	switch req.Op {
	case OpTest:
		ti.ElapsedMs = time.Since(start).Milliseconds()
		return connector.ReadResult{Body: ti}, nil
	case OpSchemas:
		res, err = c.catalogQuery(ctx, tx, lim, `SELECT n.nspname AS schema, pg_catalog.pg_get_userbyid(n.nspowner) AS owner
 FROM pg_catalog.pg_namespace n WHERE n.nspname = ANY($1::text[]) AND pg_catalog.has_schema_privilege(n.oid, 'USAGE') ORDER BY 1`, conn.Schemas)
	case OpTables:
		schemas := conn.Schemas
		if s := req.Params["schema"]; s != "" {
			schemas = []string{s}
		}
		res, err = c.catalogQuery(ctx, tx, lim, `SELECT n.nspname AS schema, c.relname AS name,
 CASE c.relkind WHEN 'r' THEN 'table' WHEN 'p' THEN 'partitioned table' WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized view' WHEN 'f' THEN 'foreign table' END AS kind
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = ANY($1::text[]) AND c.relkind IN ('r','p','v','m','f') AND pg_catalog.has_table_privilege(c.oid, 'SELECT')
 ORDER BY 1, 2 LIMIT 500`, schemas)
	case OpColumns:
		sch, tbl, _ := splitTable(req.Params["table"], conn.Schemas)
		res, err = c.catalogQuery(ctx, tx, lim, `SELECT a.attnum::int AS position, a.attname AS name, pg_catalog.format_type(a.atttypid, a.atttypmod) AS type,
 CASE WHEN a.attnotnull THEN 'NO' ELSE 'YES' END AS nullable
 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = $1::text AND c.relname = $2::text AND a.attnum > 0 AND NOT a.attisdropped AND pg_catalog.has_table_privilege(c.oid, 'SELECT')
 ORDER BY a.attnum`, sch, tbl)
	case OpQuery:
		res, err = c.cursorQuery(ctx, tx, lim, sql, args)
	}
	if err != nil {
		return connector.ReadResult{}, c.classify(err)
	}
	res.ElapsedMs = time.Since(start).Milliseconds()
	return connector.ReadResult{Body: res}, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]{0,62}$`)

// splitTable interpreta «tabla» o «esquema.tabla» (identificadores simples, sin comillas).
func splitTable(s string, allowed []string) (schema, table string, f *connector.Failure) {
	if s == "" {
		return "", "", fail(400, ErrBadRequest, "falta la tabla (esquema.tabla)")
	}
	parts := strings.Split(s, ".")
	switch len(parts) {
	case 1:
		schema, table = allowed[0], parts[0]
	case 2:
		schema, table = parts[0], parts[1]
	default:
		return "", "", fail(400, ErrBadRequest, "use esquema.tabla")
	}
	if !identRe.MatchString(schema) || !identRe.MatchString(table) {
		return "", "", fail(400, ErrBadRequest, "esquema y tabla deben ser identificadores simples")
	}
	if !contains(allowed, schema) {
		return "", "", fail(403, ErrSchemaDenied, "el esquema no está entre los habilitados para esta conexión")
	}
	return schema, table, nil
}

// parseArgs: «args» es un arreglo JSON de cadenas o null (valores de $1…$n, enviados como TEXTO).
func parseArgs(raw string, want int) ([]any, *connector.Failure) {
	var list []*string
	if raw != "" {
		if len(raw) > maxArgBytes {
			return nil, fail(400, ErrBadRequest, "argumentos demasiado grandes")
		}
		dec := json.NewDecoder(strings.NewReader(raw))
		if err := dec.Decode(&list); err != nil {
			return nil, fail(400, ErrBadRequest, "args debe ser un arreglo JSON de cadenas o null")
		}
		if _, err := dec.Token(); err != io.EOF {
			return nil, fail(400, ErrBadRequest, "args debe ser un arreglo JSON de cadenas o null")
		}
	}
	if len(list) != want {
		return nil, fail(400, ErrBadRequest, fmt.Sprintf("la consulta usa %d parámetro(s) y se enviaron %d", want, len(list)))
	}
	out := make([]any, len(list))
	for i, p := range list {
		if p != nil {
			out[i] = *p
		} // nil → NULL
	}
	return out, nil
}

// ---------- conexión ----------

// EnvVars devuelve los NOMBRES de las variables de entorno PG* presentes (nunca sus valores). El conector
// se niega a conectar si hay alguna: libpq/pgx las usan para completar o sustituir parámetros (host,
// servicio, opciones, certificados…) y la configuración debe venir ÚNICAMENTE del catálogo protegido.
func EnvVars() []string {
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "PG") {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// connect abre la conexión de LECTURA con todos los parámetros fijados explícitamente.
func (c *Connector) connect(ctx context.Context, conn connections.Connection, key connector.Secret, lim connections.Limits) (*pgx.Conn, *connector.Failure) {
	return c.connectAs(ctx, conn, conn.Read.User, true, key, lim)
}

// connectAs abre una conexión como el usuario indicado. readOnly=true: sesión de solo lectura (credencial de LECTURA);
// readOnly=false: SOLO la usa la ruta de escritura aprobada (write.go) con la credencial de ESCRITURA.
func (c *Connector) connectAs(ctx context.Context, conn connections.Connection, user string, readOnly bool, key connector.Secret, lim connections.Limits) (*pgx.Conn, *connector.Failure) {
	if names := EnvVars(); len(names) > 0 {
		return nil, fail(500, "environment_not_clean", "el proceso tiene variables de entorno PG* ("+strings.Join(names, ", ")+"); se rechazan para que el entorno no pueda alterar la conexión")
	}
	pw, err := key()
	if err != nil {
		return nil, fail(503, ErrCredential, "la credencial de la conexión no está disponible")
	}
	// la contraseña debe ser UTF-8 válido: se normaliza con x/text (SASLprep) y una entrada no válida no debe llegar ahí
	if pw == "" || !utf8.ValidString(pw) {
		return nil, fail(503, ErrCredential, "la credencial de la conexión no es válida")
	}
	c.red.Add(pw)
	tlsCfg, f := c.tlsConfig(conn)
	if f != nil {
		return nil, f
	}
	// El DSN contiene un marcador de contraseña para que NUNCA se consulte ~/.pgpass; los valores reales
	// se fijan después sobre la configuración, de modo que ninguna variable PG* pueda sustituirlos.
	cfg, err := pgx.ParseConfig("host=placeholder port=1 dbname=placeholder user=placeholder password=placeholder sslmode=disable")
	if err != nil {
		return nil, fail(500, "internal_error", "configuración de conexión no válida")
	}
	cc := &cfg.Config
	cc.Host, cc.Port, cc.Database, cc.User, cc.Password = conn.Host, uint16(conn.Port), conn.Database, user, pw
	cc.TLSConfig = tlsCfg
	cc.Fallbacks = nil
	cc.ConnectTimeout = connectTimeout
	cc.ValidateConnect = nil
	cc.AfterConnect = nil
	cc.OnNotice = func(*pgconn.PgConn, *pgconn.Notice) {}
	cc.OnNotification = nil
	cc.DialFunc = (&net.Dialer{Timeout: connectTimeout}).DialContext
	appName, roMode, sp := "secex-read", "on", searchPath(conn.Schemas)
	if !readOnly {
		appName, roMode, sp = "secex-write", "off", "pg_catalog" // las escrituras califican siempre esquema.tabla
	}
	cc.RuntimeParams = map[string]string{
		"application_name":                    appName,
		"client_encoding":                     "UTF8",
		"statement_timeout":                   strconv.Itoa(lim.StatementTimeoutMs),
		"lock_timeout":                        strconv.Itoa(lim.LockTimeoutMs),
		"idle_in_transaction_session_timeout": strconv.Itoa(lim.StatementTimeoutMs + 5000),
		"default_transaction_read_only":       roMode,
		"search_path":                         sp,
		"TimeZone":                            "UTC",
		"DateStyle":                           "ISO, YMD",
		"IntervalStyle":                       "iso_8601",
		"extra_float_digits":                  "3",
		"bytea_output":                        "hex",
		"standard_conforming_strings":         "on",
	}
	// protocolo extendido con TEXTO y tipos inferidos por el servidor: una sentencia por Parse, sin
	// interpolación en el cliente (nunca el protocolo simple).
	cfg.DefaultQueryExecMode = pgx.QueryExecModeExec
	pc, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, c.classifyConnect(err)
	}
	return pc, nil
}

func searchPath(schemas []string) string {
	// pg_catalog primero (sus funciones no se pueden sustituir), luego los esquemas habilitados; pg_temp queda excluido
	q := make([]string, 0, len(schemas)+1)
	q = append(q, "pg_catalog")
	for _, s := range schemas {
		q = append(q, `"`+s+`"`)
	}
	return strings.Join(q, ", ")
}

// migrationSearchPath pone los esquemas habilitados delante de pg_catalog. PostgreSQL crea los objetos sin esquema
// en el primer esquema nombrado en search_path: con pg_catalog delante, todo CREATE sin esquema iba a pg_catalog y
// fallaba con 42501. Que una función del esquema tape a una de pg_catalog no da nada nuevo en una migración: el
// script aprobado ya puede hacer cualquier cosa en esos esquemas.
func migrationSearchPath(schemas []string) string {
	q := make([]string, 0, len(schemas)+1)
	for _, s := range schemas {
		q = append(q, `"`+s+`"`)
	}
	return strings.Join(append(q, "pg_catalog"), ", ")
}

func (c *Connector) tlsConfig(conn connections.Connection) (*tls.Config, *connector.Failure) {
	if conn.TLS.Mode == connections.TLSDisable {
		// solo posible para bucle local + dev (el catálogo lo impone); se vuelve a comprobar aquí
		if ip := net.ParseIP(conn.Host); !(strings.EqualFold(conn.Host, "localhost") || ip != nil && ip.IsLoopback()) || conn.Environment != connections.EnvDev {
			return nil, fail(500, "internal_error", "configuración TLS no válida")
		}
		return nil, nil
	}
	var pool *x509.CertPool
	ca, err := c.st.LoadCA(conn)
	switch {
	case err != nil:
		return nil, fail(503, ErrCredential, "la CA de la conexión no está disponible")
	case ca != nil:
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, fail(503, ErrCredential, "la CA de la conexión no es un PEM válido")
		}
	default:
		if pool, err = x509.SystemCertPool(); err != nil || pool == nil {
			return nil, fail(503, ErrCredential, "no se pudieron cargar las raíces del sistema")
		}
	}
	return &tls.Config{ServerName: conn.Host, RootCAs: pool, MinVersion: tls.VersionTLS12, Time: c.now}, nil
}

// guard verifica el destino y el rol dentro de la transacción de solo lectura.
func (c *Connector) guard(ctx context.Context, tx pgx.Tx, conn connections.Connection) (*TestResult, *connector.Failure) {
	var db, cur, sess string
	var vnum int
	var ver string
	if err := tx.QueryRow(ctx, `SELECT current_database(), current_user, session_user, current_setting('server_version_num')::int, current_setting('server_version')`).Scan(&db, &cur, &sess, &vnum, &ver); err != nil {
		return nil, c.classify(err)
	}
	if db != conn.Database || cur != conn.Read.User || sess != conn.Read.User {
		return nil, fail(502, ErrTargetMismatch, "el servidor no es el destino esperado para esta conexión")
	}
	if vnum < minServerVersion {
		return nil, fail(502, ErrUnsupported, "versión de PostgreSQL no soportada (mínimo 12)")
	}
	ti := &TestResult{OK: true, ServerVersion: ver, TLS: "verify-full", TargetCheck: "weak (database, user)", Warnings: []string{}}
	if conn.TLS.Mode == connections.TLSDisable {
		ti.TLS = "disabled-loopback"
		ti.Warnings = append(ti.Warnings, "TLS deshabilitado (solo se admite en bucle local, ambiente dev)")
	}
	if conn.SystemIdentifier != "" {
		var sid string
		if err := tx.QueryRow(ctx, `SELECT system_identifier::text FROM pg_catalog.pg_control_system()`).Scan(&sid); err != nil {
			return nil, fail(502, ErrPinUnverifiable, "no se pudo verificar la huella del servidor (el rol necesita EXECUTE sobre pg_control_system)")
		}
		if sid != conn.SystemIdentifier {
			return nil, fail(502, ErrTargetMismatch, "el servidor no es el destino esperado para esta conexión")
		}
		ti.TargetCheck = "strong (system_identifier)"
	}
	var super, crole, cdb, repl, byp, srvRoles, writes, createSchema, createDB bool
	err := tx.QueryRow(ctx, `SELECT r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls,
 (pg_catalog.pg_has_role(current_user, 'pg_write_server_files', 'MEMBER') OR pg_catalog.pg_has_role(current_user, 'pg_execute_server_program', 'MEMBER')
  OR pg_catalog.pg_has_role(current_user, 'pg_read_server_files', 'MEMBER') OR pg_catalog.pg_has_role(current_user, 'pg_signal_backend', 'MEMBER')),
 EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace nn ON nn.oid = c.relnamespace
   WHERE nn.nspname !~ '^pg_' AND nn.nspname <> 'information_schema' AND c.relkind IN ('r','p','f','v','m','S') AND (
    CASE WHEN c.relkind = 'S' THEN (pg_catalog.has_sequence_privilege(c.oid, 'UPDATE') OR pg_catalog.has_sequence_privilege(c.oid, 'USAGE'))
         ELSE (pg_catalog.has_table_privilege(c.oid, 'INSERT') OR pg_catalog.has_table_privilege(c.oid, 'UPDATE')
               OR pg_catalog.has_table_privilege(c.oid, 'DELETE') OR pg_catalog.has_table_privilege(c.oid, 'TRUNCATE')) END)),
 EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND pg_catalog.has_schema_privilege(n.oid, 'CREATE')),
 pg_catalog.has_database_privilege(current_database(), 'CREATE')
 FROM pg_catalog.pg_roles r WHERE r.rolname = current_user`).Scan(&super, &crole, &cdb, &repl, &byp, &srvRoles, &writes, &createSchema, &createDB)
	if err != nil {
		return nil, c.classify(err)
	}
	var why []string
	for name, bad := range map[string]bool{"superusuario": super, "createrole": crole, "createdb": cdb, "replication": repl, "bypassrls": byp,
		"roles de servidor (pg_*_server_*, pg_signal_backend)": srvRoles, "privilegios de escritura sobre alguna relación o secuencia": writes} {
		if bad {
			why = append(why, name)
		}
	}
	if len(why) > 0 {
		sort.Strings(why)
		return nil, fail(403, ErrRoleNotReadOnly, "el usuario técnico de lectura tiene privilegios que no corresponden a un rol de solo lectura ("+strings.Join(why, "; ")+"); corrija el rol en PostgreSQL")
	}
	ti.ReadOnlyRole = true
	if createSchema {
		ti.Warnings = append(ti.Warnings, "el rol tiene CREATE sobre algún esquema (no puede usarse en una transacción de solo lectura, pero conviene revocarlo)")
	}
	if createDB {
		ti.Warnings = append(ti.Warnings, "el rol tiene CREATE sobre la base de datos (conviene revocarlo)")
	}
	return ti, nil
}

// ---------- ejecución ----------

type pgQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// exec ejecuta una sentencia por el protocolo EXTENDIDO (Query nunca cae al protocolo simple, a diferencia
// de Exec sin argumentos) y la consume.
func execExtended(ctx context.Context, q pgQuerier, sql string, args ...any) error {
	all := append([]any{pgx.QueryExecModeExec}, args...)
	rows, err := q.Query(ctx, sql, all...)
	if err != nil {
		return err
	}
	rows.Close()
	return rows.Err()
}

// cursorQuery ejecuta la consulta del agente mediante un cursor: el servidor solo materializa las filas que se piden.
func (c *Connector) cursorQuery(ctx context.Context, tx pgx.Tx, lim connections.Limits, sql string, args []any) (*Result, error) {
	if err := execExtended(ctx, tx, "DECLARE "+cursorName+" NO SCROLL CURSOR WITHOUT HOLD FOR "+sql, args...); err != nil {
		return nil, err
	}
	res := &Result{Limits: Limits{lim.MaxRows, lim.MaxBytes, lim.StatementTimeoutMs}, Rows: [][]*string{}}
	first := true
	for {
		n := lim.MaxRows + 1 - res.RowCount
		if n > fetchBatch {
			n = fetchBatch
		}
		if n <= 0 {
			break
		}
		rows, err := tx.Query(ctx, "FETCH FORWARD "+strconv.Itoa(n)+" FROM "+cursorName, pgx.QueryExecModeExec, pgx.QueryResultFormats{pgx.TextFormatCode})
		if err != nil {
			return nil, err
		}
		if first {
			res.Columns = columns(tx, rows.FieldDescriptions())
			res.bytes = 64
			for _, col := range res.Columns {
				res.bytes += len(col.Name) + len(col.Type) + 40
			}
			first = false
		}
		got := 0
		stop := ""
		for rows.Next() {
			got++
			if res.RowCount >= lim.MaxRows {
				stop = "max_rows" // la fila extra solo demuestra que hay más
				break
			}
			raw := rows.RawValues()
			row := make([]*string, len(raw))
			rowBytes := 2
			for i, v := range raw {
				if v == nil {
					rowBytes += 5
					continue
				}
				s := string(v)
				if red := c.red.Scrub(s); red != s {
					s, res.Redacted = red, true
				}
				row[i] = &s
				rowBytes += len(s) + 3
			}
			if res.bytes+rowBytes > lim.MaxBytes {
				stop = "max_bytes"
				break
			}
			res.Rows = append(res.Rows, row)
			res.RowCount++
			res.bytes += rowBytes
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if stop != "" {
			res.Truncated, res.TruncatedBy = true, stop
			break
		}
		if got < n { // el cursor se agotó
			break
		}
	}
	_ = execExtended(ctx, tx, "CLOSE "+cursorName)
	if res.Columns == nil {
		res.Columns = []Column{}
	}
	return res, nil
}

// catalogQuery ejecuta una consulta FIJA del propio conector (listados de catálogo).
func (c *Connector) catalogQuery(ctx context.Context, tx pgx.Tx, lim connections.Limits, sql string, args ...any) (*Result, error) {
	if len(args) == 1 {
		if l, ok := args[0].([]string); ok {
			args = []any{l}
		}
	}
	all := append([]any{pgx.QueryExecModeExec, pgx.QueryResultFormats{pgx.TextFormatCode}}, args...)
	rows, err := tx.Query(ctx, sql, all...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := &Result{Limits: Limits{lim.MaxRows, lim.MaxBytes, lim.StatementTimeoutMs}, Rows: [][]*string{}}
	res.Columns = columns(tx, rows.FieldDescriptions())
	for rows.Next() {
		if res.RowCount >= maxCatalogRows || res.RowCount >= lim.MaxRows {
			res.Truncated, res.TruncatedBy = true, "max_rows"
			break
		}
		raw := rows.RawValues()
		row := make([]*string, len(raw))
		for i, v := range raw {
			if v != nil {
				s := string(v)
				row[i] = &s
				res.bytes += len(s) + 3
			}
		}
		res.Rows = append(res.Rows, row)
		res.RowCount++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return res, nil
}

func columns(tx pgx.Tx, fds []pgconn.FieldDescription) []Column {
	out := make([]Column, len(fds))
	tm := tx.Conn().TypeMap()
	for i, fd := range fds {
		name := "oid:" + strconv.FormatUint(uint64(fd.DataTypeOID), 10)
		if t, ok := tm.TypeForOID(fd.DataTypeOID); ok {
			name = t.Name
		}
		out[i] = Column{Name: fd.Name, Type: name, OID: fd.DataTypeOID}
	}
	return out
}

// ---------- errores ----------

// classify traduce un error a un rechazo público SIN revelar host, puerto, usuario ni credenciales.
// classifyConnect clasifica un fallo al ABRIR la conexión. Un plazo agotado aquí es connect_timeout, nunca
// statement_timeout: no se llegó a ejecutar nada, y confundirlos lleva a reescribir consultas que no eran el problema.
func (c *Connector) classifyConnect(err error) *connector.Failure {
	if !errors.Is(err, context.Canceled) && (errors.Is(err, context.DeadlineExceeded) || pgconn.Timeout(err)) {
		return fail(504, ErrConnectTimeout, "se agotó el tiempo de conexión")
	}
	return c.classify(err)
}

func (c *Connector) classify(err error) *connector.Failure {
	var ve *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var he x509.HostnameError
	var ci x509.CertificateInvalidError
	switch {
	case errors.As(err, &ve), errors.As(err, &ua), errors.As(err, &he), errors.As(err, &ci):
		return fail(502, ErrTLSFailed, "el certificado del servidor no es válido para esta conexión")
	case errors.Is(err, context.Canceled):
		return fail(499, ErrCanceled, "la consulta fue cancelada")
	case errors.Is(err, context.DeadlineExceeded):
		return fail(504, ErrStmtTimeout, "se superó el tiempo máximo de la consulta")
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "57014":
			return fail(504, ErrStmtTimeout, "se superó el tiempo máximo de la consulta")
		case "55P03":
			return fail(409, ErrLockTimeout, "se superó el tiempo máximo de espera de bloqueos")
		case "28P01", "28000":
			return fail(502, ErrAuthFailed, "el servidor rechazó las credenciales de la conexión")
		case "3D000":
			return fail(502, ErrTargetMismatch, "la base de datos no existe en el servidor")
		case "42501":
			return fail(403, "permission_denied", c.msg(pe))
		case "25006":
			return fail(403, "read_only_violation", "la transacción es de solo lectura")
		case "53300":
			return fail(503, "server_busy", "el servidor no admite más conexiones")
		case "57P01", "57P02", "57P03":
			return fail(502, ErrConnectionLost, "el servidor cerró la conexión")
		}
		if strings.HasPrefix(pe.Code, "42") || strings.HasPrefix(pe.Code, "22") || strings.HasPrefix(pe.Code, "21") || strings.HasPrefix(pe.Code, "0A") {
			return fail(400, "query_error", c.msg(pe))
		}
		return fail(502, "database_error", "error del servidor PostgreSQL (código "+pe.Code+")")
	}
	var ne net.Error
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed), errors.Is(err, os.ErrDeadlineExceeded):
		return fail(502, ErrConnectionLost, "se perdió la conexión con el servidor")
	case strings.Contains(strings.ToLower(err.Error()), "server refused tls"):
		return fail(502, ErrTLSUnavailable, "el servidor no admite TLS y esta conexión lo exige")
	case strings.Contains(strings.ToLower(err.Error()), "tls error"), strings.Contains(strings.ToLower(err.Error()), "certificate"):
		return fail(502, ErrTLSFailed, "no se pudo establecer TLS con el servidor")
	case errors.As(err, &ne) && ne.Timeout():
		return fail(504, ErrConnectTimeout, "se agotó el tiempo de conexión")
	}
	if pgconn.Timeout(err) {
		return fail(504, ErrConnectTimeout, "se agotó el tiempo de conexión")
	}
	if strings.Contains(strings.ToLower(err.Error()), "conn closed") || strings.Contains(strings.ToLower(err.Error()), "conn busy") || strings.Contains(strings.ToLower(err.Error()), "unexpected eof") {
		return fail(502, ErrConnectionLost, "se perdió la conexión con el servidor")
	}
	c.logf("PostgreSQL: error de conexión no clasificado (%T)", err)
	return fail(502, ErrConnectFailed, "no se pudo conectar con el servidor")
}

// msg devuelve el mensaje de un error del servidor (sintaxis, objeto inexistente, permisos): útil para
// reescribir la consulta. Puede citar nombres de objetos; se depura de secretos y se acota.
func (c *Connector) msg(pe *pgconn.PgError) string {
	m := pe.Message
	if pe.Position > 0 {
		m += " (posición " + strconv.Itoa(int(pe.Position)) + ")"
	}
	m = c.red.Scrub(m)
	if len(m) > maxErrMsg {
		m = m[:maxErrMsg] + "…"
	}
	return m
}
