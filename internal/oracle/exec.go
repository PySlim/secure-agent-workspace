package oracle

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sijms/go-ora/v3/network"

	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/oraguard"
)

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

// exec abre la conexión, la sesión de SOLO LECTURA y ejecuta la operación.
func (c *Connector) exec(ctx context.Context, conn connections.Connection, plan dialPlan, cfg *tls.Config, r request, connected *atomic.Bool) (connector.ReadResult, *connector.Failure) {
	start := time.Now()
	db, f := c.open(plan, cfg)
	if f != nil {
		return connector.ReadResult{}, f
	}
	defer db.Close()
	// La apertura tiene su propio plazo: el CONNECT TIMEOUT del controlador solo cubre el dial TCP, y go-ora deja de
	// vigilar este contexto en cuanto la conexión queda abierta.
	cctx, ccancel := context.WithTimeout(ctx, connectTimeout)
	cx, err := db.Conn(cctx)
	timedOut := errors.Is(cctx.Err(), context.DeadlineExceeded)
	ccancel()
	if err != nil {
		return connector.ReadResult{}, c.classifyConnect(ctx, err, timedOut)
	}
	connected.Store(true)
	defer func() {
		cc, cf := context.WithTimeout(context.Background(), 2*time.Second)
		defer cf()
		_, _ = cx.ExecContext(cc, "ROLLBACK") // las lecturas nunca se confirman
		_ = cx.Close()
	}()
	// PRIMERA sentencia de la sesión: transacción de solo lectura (secuencia verificada en F5-B)
	if err := startReadOnly(ctx, cx); err != nil {
		return connector.ReadResult{}, c.classify(err)
	}
	if c.hookAfterReadOnly != nil { // solo pruebas: permite comprobar que la sesión ya es de solo lectura
		c.hookAfterReadOnly(ctx, cx)
	}
	ti, cur, f := c.guard(ctx, cx, conn)
	if f != nil {
		return connector.ReadResult{}, f
	}
	if r.op == OpTest {
		ti.ElapsedMs = time.Since(start).Milliseconds()
		return connector.ReadResult{Body: ti}, nil
	}
	// plazo de la SENTENCIA (la conexión y las comprobaciones previas tienen el suyo): Oracle no tiene statement_timeout
	// y la cancelación por contexto puede tardar segundos en surtir efecto (se documenta); el perfil CPU_PER_CALL es la
	// defensa del servidor.
	ctx, qcancel := context.WithTimeout(ctx, time.Duration(r.lim.StatementTimeoutMs)*time.Millisecond)
	defer qcancel()
	var res *Result
	switch r.op {
	case OpSchemas:
		res, err = c.catalog(ctx, cx, r.lim, c.schemasSQL(conn, cur))
	case OpTables:
		res, err = c.catalog(ctx, cx, r.lim, c.tablesSQL(conn, cur, r.schema))
	case OpColumns:
		res, err = c.catalog(ctx, cx, r.lim, `SELECT c.column_id AS position, c.column_name AS name,
 CASE WHEN c.data_type IN ('VARCHAR2','NVARCHAR2','CHAR','NCHAR') THEN c.data_type || '(' || c.char_length || CASE WHEN c.data_type IN ('VARCHAR2','CHAR') THEN CASE c.char_used WHEN 'C' THEN ' CHAR' ELSE ' BYTE' END ELSE '' END || ')'
      WHEN c.data_type = 'NUMBER' THEN 'NUMBER' || CASE WHEN c.data_precision IS NULL AND c.data_scale IS NULL THEN '' WHEN c.data_scale IS NULL OR c.data_scale = 0 THEN '(' || c.data_precision || ')' ELSE '(' || c.data_precision || ',' || c.data_scale || ')' END
      WHEN c.data_type = 'RAW' THEN 'RAW(' || c.data_length || ')'
      ELSE c.data_type END AS type,
 CASE c.nullable WHEN 'N' THEN 'NO' ELSE 'YES' END AS nullable
 FROM all_tab_columns c JOIN all_objects o ON o.owner = c.owner AND o.object_name = c.table_name AND o.object_type IN ('TABLE','VIEW','MATERIALIZED VIEW')
 WHERE c.owner = :1 AND c.table_name = :2 ORDER BY c.column_id`, r.owner, r.table)
	case OpQuery:
		if f := c.checkScope(ctx, cx, conn, cur, r.q); f != nil {
			return connector.ReadResult{}, f
		}
		res, err = c.query(ctx, cx, r.lim, r.q.SQL, r.args)
	}
	if err != nil {
		var uf *unsupportedErr
		if errors.As(err, &uf) {
			return connector.ReadResult{}, fail(400, ErrUnsupportedType, "la consulta devuelve un valor de tipo no soportado ("+uf.what+"); conviértalo con TO_CHAR o CAST")
		}
		return connector.ReadResult{}, c.classify(err)
	}
	res.ElapsedMs = time.Since(start).Milliseconds()
	res.target = ti.TargetCheck
	return connector.ReadResult{Body: res}, nil
}

// startReadOnly: SET TRANSACTION READ ONLY como primera sentencia (BeginTx(ReadOnly) no está soportado por el controlador).
// NO impide los efectos de una función PRAGMA AUTONOMOUS_TRANSACTION: por eso existen las demás capas.
func startReadOnly(ctx context.Context, cx *sql.Conn) error {
	_, err := cx.ExecContext(ctx, "SET TRANSACTION READ ONLY")
	return err
}

func inList(n int, from int) string {
	ph := make([]string, n)
	for i := range ph {
		ph[i] = ":" + strconv.Itoa(from+i)
	}
	return strings.Join(ph, ",")
}

// visibleOwners devuelve los propietarios cuyo contenido se puede mostrar: los esquemas configurados o, si no hay,
// el del propio usuario técnico.
func visibleOwners(conn connections.Connection, cur string) []string {
	if len(conn.Schemas) > 0 {
		return conn.Schemas
	}
	return []string{cur}
}

type fixed struct {
	sql  string
	args []any
}

func argsOf(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// Los listados usan SOLO las vistas ALL_*: muestran lo que el usuario técnico puede ver con SUS privilegios reales (nunca
// DBA_* ni una cuenta con más privilegios).
func (c *Connector) schemasSQL(conn connections.Connection, cur string) fixed {
	ow := visibleOwners(conn, cur)
	return fixed{`SELECT o.owner AS schema, COUNT(*) AS objects FROM all_objects o WHERE o.object_type IN ('TABLE','VIEW','MATERIALIZED VIEW') AND o.owner IN (` + inList(len(ow), 1) + `)
 GROUP BY o.owner ORDER BY 1`, argsOf(ow)}
}

func (c *Connector) tablesSQL(conn connections.Connection, cur, schema string) fixed {
	ow := visibleOwners(conn, cur)
	if schema != "" {
		ow = []string{schema}
	}
	return fixed{`SELECT o.owner AS schema, o.object_name AS name, CASE o.object_type WHEN 'TABLE' THEN 'table' WHEN 'VIEW' THEN 'view' ELSE 'materialized view' END AS kind
 FROM all_objects o WHERE o.object_type IN ('TABLE','VIEW','MATERIALIZED VIEW') AND o.owner IN (` + inList(len(ow), 1) + `)
 AND (o.owner = SYS_CONTEXT('USERENV','CURRENT_SCHEMA') OR EXISTS (SELECT 1 FROM all_tab_privs p WHERE p.table_schema = o.owner AND p.table_name = o.object_name AND p.privilege = 'SELECT'))
 ORDER BY 1, 2 FETCH FIRST 500 ROWS ONLY`, argsOf(ow)}
}

// catalog ejecuta una consulta FIJA del propio conector (listados de catálogo).
func (c *Connector) catalog(ctx context.Context, cx *sql.Conn, lim connections.Limits, q any, extra ...any) (*Result, error) {
	var text string
	var args []any
	switch v := q.(type) {
	case fixed:
		text, args = v.sql, v.args
	case string:
		text, args = v, extra
	}
	rows, err := cx.QueryContext(ctx, text, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := &Result{Limits: Limits{lim.MaxRows, lim.MaxBytes, lim.StatementTimeoutMs}, Rows: [][]*string{}}
	if err := c.fill(rows, res, lim, minInt(maxCatalogRows, lim.MaxRows)); err != nil {
		return nil, err
	}
	return res, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// query ejecuta la consulta del agente (ya clasificada y con el alcance comprobado).
func (c *Connector) query(ctx context.Context, cx *sql.Conn, lim connections.Limits, text string, args []any) (*Result, error) {
	rows, err := cx.QueryContext(ctx, text, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := &Result{Limits: Limits{lim.MaxRows, lim.MaxBytes, lim.StatementTimeoutMs}, Rows: [][]*string{}}
	if err := c.fill(rows, res, lim, lim.MaxRows); err != nil {
		return nil, err
	}
	return res, nil
}

type unsupportedErr struct{ what string }

func (e *unsupportedErr) Error() string { return "unsupported type " + e.what }

// fill lee filas aplicando los límites de filas y bytes MIENTRAS se leen.
func (c *Connector) fill(rows *sql.Rows, res *Result, lim connections.Limits, maxRows int) error {
	cts, err := rows.ColumnTypes()
	if err != nil {
		return err
	}
	n := len(cts)
	res.Columns = make([]Column, n)
	numeric := make([]bool, n)
	res.bytes = 64
	for i, ct := range cts {
		if _, _, ok := ct.DecimalSize(); ok {
			numeric[i] = true
		}
		res.Columns[i] = Column{Name: ct.Name(), Type: "unknown"}
		res.bytes += len(ct.Name()) + 48
	}
	vals := make([]any, n)
	ptrs := make([]any, n)
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if res.RowCount >= maxRows {
			res.Truncated, res.TruncatedBy = true, "max_rows" // la fila extra solo demuestra que hay más
			break
		}
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		row := make([]*string, n)
		rowBytes := 2
		for i, v := range vals {
			s, kind, err := formatValue(v, numeric[i])
			if err != nil {
				return err
			}
			if kind != "" && res.Columns[i].Type == "unknown" {
				res.Columns[i].Type = kind
			}
			if s == nil {
				rowBytes += 5
				continue
			}
			if red := c.red.Scrub(*s); red != *s {
				*s, res.Redacted = red, true
			}
			row[i] = s
			rowBytes += len(*s) + 3
		}
		if res.bytes+rowBytes > lim.MaxBytes {
			res.Truncated, res.TruncatedBy = true, "max_bytes"
			break
		}
		res.Rows = append(res.Rows, row)
		res.RowCount++
		res.bytes += rowBytes
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if res.Columns == nil {
		res.Columns = []Column{}
	}
	return nil
}

// formatValue convierte un valor del controlador en TEXTO sin alterar números ni fechas. Devuelve la clase del valor.
//   - NUMBER llega como cadena exacta del servidor y se conserva tal cual (sin pasar por float64);
//   - RAW nulo y vacío son lo mismo en Oracle (no existe RAW vacío): se devuelve null;
//   - fechas: sin zona horaria para DATE/TIMESTAMP; con desplazamiento explícito para TIMESTAMP WITH TIME ZONE.
func formatValue(v any, numeric bool) (*string, string, error) {
	str := func(s, kind string) (*string, string, error) { return &s, kind, nil }
	switch x := v.(type) {
	case nil:
		return nil, "", nil
	case string:
		if numeric {
			return str(x, "number")
		}
		return str(x, "text")
	case []byte:
		if len(x) == 0 {
			return nil, "binary", nil
		}
		return str(hex.EncodeToString(x), "binary")
	case time.Time:
		if x.Location() == time.UTC {
			return str(x.Format("2006-01-02T15:04:05.999999999"), "datetime")
		}
		return str(x.Format("2006-01-02T15:04:05.999999999-07:00"), "datetime")
	case int64:
		return str(strconv.FormatInt(x, 10), "number")
	case int32:
		return str(strconv.FormatInt(int64(x), 10), "number")
	case int:
		return str(strconv.Itoa(x), "number")
	case float64:
		return str(fmtFloat(x, 64), "number")
	case float32:
		return str(fmtFloat(float64(x), 32), "number")
	}
	return nil, "", &unsupportedErr{what: fmt.Sprintf("%T", v)}
}

func fmtFloat(f float64, bits int) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	return strconv.FormatFloat(f, 'g', -1, bits)
}

// ---------- verificación del destino y del rol ----------

func (c *Connector) guard(ctx context.Context, cx *sql.Conn, conn connections.Connection) (*TestResult, string, *connector.Failure) {
	var svc, pdb, inst, sessUser, curUser, curSchema, proto, ver sql.NullString
	err := cx.QueryRowContext(ctx, `SELECT SYS_CONTEXT('USERENV','SERVICE_NAME'), SYS_CONTEXT('USERENV','CON_NAME'), SYS_CONTEXT('USERENV','INSTANCE_NAME'),
 SYS_CONTEXT('USERENV','SESSION_USER'), SYS_CONTEXT('USERENV','CURRENT_USER'), SYS_CONTEXT('USERENV','CURRENT_SCHEMA'),
 SYS_CONTEXT('USERENV','NETWORK_PROTOCOL'), (SELECT MAX(version) FROM product_component_version) FROM dual`).Scan(&svc, &pdb, &inst, &sessUser, &curUser, &curSchema, &proto, &ver)
	if err != nil {
		return nil, "", c.classify(err)
	}
	user := strings.ToUpper(conn.Read.User)
	if !strings.EqualFold(sessUser.String, conn.Read.User) || !strings.EqualFold(curUser.String, conn.Read.User) || !strings.EqualFold(curSchema.String, conn.Read.User) {
		return nil, "", fail(502, ErrTargetMismatch, "el servidor no es el destino esperado para esta conexión")
	}
	wantProto := "tcps"
	if conn.TLS.Mode == connections.TLSDisable {
		wantProto = "tcp"
	}
	if !strings.EqualFold(proto.String, wantProto) { // nunca una degradación silenciosa de TCPS
		return nil, "", fail(502, ErrTLSFailed, "el protocolo de la sesión no es el exigido por la conexión")
	}
	ti := &TestResult{OK: true, ServerVersion: ver.String, TLS: "tcps-verify-full", TargetCheck: "service", Warnings: []string{},
		Identity: Identity{Service: "verified", PDB: "unpinned", Instance: "unpinned"}}
	switch {
	case conn.TLS.Mode == connections.TLSDisable:
		ti.TLS = "disabled-loopback"
		ti.Warnings = append(ti.Warnings, "TLS deshabilitado (solo se admite en bucle local, ambiente dev)")
	case conn.TLS.WalletRef != "":
		ti.TLS = "tcps-wallet"
	}
	// identidad esperada del destino
	switch {
	case conn.ServiceName != "":
		if !strings.EqualFold(svc.String, conn.ServiceName) {
			return nil, "", fail(502, ErrTargetMismatch, "el servidor no es el destino esperado para esta conexión")
		}
	default: // SID: la identidad es la instancia
		if !strings.EqualFold(inst.String, conn.SID) {
			return nil, "", fail(502, ErrTargetMismatch, "el servidor no es el destino esperado para esta conexión")
		}
		ti.Identity.Service = "sid-instance"
	}
	if conn.PDB != "" {
		if !strings.EqualFold(pdb.String, conn.PDB) {
			return nil, "", fail(502, ErrTargetMismatch, "el servidor no es el destino esperado para esta conexión")
		}
		ti.Identity.PDB = "verified"
		ti.TargetCheck = "strong (service, pdb)"
	}
	if conn.Instance != "" {
		if !strings.EqualFold(inst.String, conn.Instance) {
			return nil, "", fail(502, ErrTargetMismatch, "el servidor no es el destino esperado para esta conexión")
		}
		ti.Identity.Instance = "verified"
	}
	if conn.PDB == "" && conn.Instance == "" {
		ti.TargetCheck = "weak (service, user)"
	}
	// rol de mínimo privilegio
	why, warn, err := c.roleProblems(ctx, cx)
	if err != nil {
		return nil, "", c.classify(err)
	}
	if len(why) > 0 {
		return nil, "", fail(403, ErrRoleNotReadOnly, "el usuario técnico de lectura tiene privilegios que no corresponden a un rol de solo lectura ("+strings.Join(why, "; ")+"); corrija el rol en Oracle")
	}
	ti.ReadOnlyRole = true
	ti.Warnings = append(ti.Warnings, warn...)
	return ti, user, nil
}

// roleProblems: privilegios que un rol de solo lectura no debe tener, y avisos no bloqueantes.
func (c *Connector) roleProblems(ctx context.Context, cx *sql.Conn) (why, warn []string, err error) {
	// 1. privilegios de sistema efectivos (directos y por roles): solo CREATE SESSION
	rows, err := cx.QueryContext(ctx, `SELECT privilege FROM session_privs WHERE privilege <> 'CREATE SESSION' ORDER BY 1 FETCH FIRST 6 ROWS ONLY`)
	if err != nil {
		return nil, nil, err
	}
	var privs []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return nil, nil, err
		}
		privs = append(privs, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if len(privs) > 0 {
		why = append(why, "privilegios de sistema: "+strings.Join(privs, ", "))
	}
	// 2. privilegios de objeto de escritura o EXECUTE sobre objetos NO mantenidos por Oracle
	var n int
	var names sql.NullString
	if err := cx.QueryRowContext(ctx, `SELECT COUNT(*), LISTAGG(DISTINCT p.privilege, ', ') WITHIN GROUP (ORDER BY p.privilege) FROM all_tab_privs p
 WHERE p.privilege IN ('INSERT','UPDATE','DELETE','ALTER','INDEX','WRITE','EXECUTE','DEBUG','MERGE VIEW','ON COMMIT REFRESH','QUERY REWRITE','FLASHBACK','READ','UNDER')
 AND p.table_schema NOT IN (SELECT username FROM all_users WHERE oracle_maintained = 'Y')
 AND p.grantee IN (SELECT SYS_CONTEXT('USERENV','SESSION_USER') FROM dual UNION ALL SELECT 'PUBLIC' FROM dual UNION ALL SELECT role FROM session_roles)`).Scan(&n, &names); err != nil {
		return nil, nil, err
	}
	if n > 0 {
		why = append(why, "privilegios de objeto: "+names.String)
	}
	// 3. perfil con CPU_PER_CALL (aviso: Oracle no tiene statement_timeout)
	var lim sql.NullString
	if err := cx.QueryRowContext(ctx, `SELECT MAX(limit) FROM user_resource_limits WHERE resource_name = 'CPU_PER_CALL'`).Scan(&lim); err == nil {
		if !lim.Valid || strings.EqualFold(lim.String, "UNLIMITED") {
			warn = append(warn, "el perfil del usuario no limita CPU_PER_CALL: Oracle no tiene statement_timeout y el plazo solo lo impone el cliente; asigne un perfil con CPU_PER_CALL")
		}
	}
	return why, warn, nil
}

// checkScope comprueba contra el catálogo REAL de Oracle (con los privilegios del usuario técnico) que cada tabla/vista
// citada es un objeto autorizado (no un sinónimo, no fuera del alcance) y que ningún identificador suelto coincide con una
// función, procedimiento, paquete o tipo visibles (llamada sin paréntesis) ni con un sinónimo de ellos o con un enlace.
func (c *Connector) checkScope(ctx context.Context, cx *sql.Conn, conn connections.Connection, cur string, q oraguard.Query) *connector.Failure {
	scope := fail(403, ErrScopeDenied, "la consulta referencia objetos fuera del alcance autorizado de esta conexión (o inexistentes)")
	if len(q.Tables) > 0 {
		allowed := map[string]bool{cur: true}
		for _, s := range conn.Schemas {
			allowed[s] = true
		}
		seen := map[[2]string]bool{}
		var refs [][2]string
		for _, t := range q.Tables {
			owner := t.Owner
			if owner == "" {
				owner = cur // un nombre sin esquema solo es válido si existe en el esquema del usuario (nunca vía sinónimo público)
			}
			if !allowed[owner] {
				return scope
			}
			k := [2]string{owner, t.Name}
			if !seen[k] {
				seen[k] = true
				refs = append(refs, k)
			}
		}
		var pairs []string
		var args []any
		for i, k := range refs {
			pairs = append(pairs, "(:"+strconv.Itoa(2*i+1)+",:"+strconv.Itoa(2*i+2)+")")
			args = append(args, k[0], k[1])
		}
		rows, err := cx.QueryContext(ctx, `SELECT owner, object_name, object_type FROM all_objects WHERE (owner, object_name) IN (`+strings.Join(pairs, ",")+`)
 AND object_type IN ('TABLE','VIEW','MATERIALIZED VIEW')`, args...)
		if err != nil {
			return c.classify(err)
		}
		found := map[[2]string]bool{}
		for rows.Next() {
			var o, n, t string
			if err := rows.Scan(&o, &n, &t); err != nil {
				rows.Close()
				return c.classify(err)
			}
			found[[2]string{o, n}] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return c.classify(err)
		}
		for _, k := range refs {
			if !found[k] {
				return scope
			}
		}
	}
	// identificadores sueltos (columnas, alias…) que coinciden con código visible: llamada a función sin paréntesis
	idents := q.Idents
	for len(idents) > 0 {
		chunk := idents
		if len(chunk) > 50 {
			chunk = chunk[:50]
		}
		idents = idents[len(chunk):]
		args := argsOf(chunk)
		var hit sql.NullString
		err := cx.QueryRowContext(ctx, `SELECT MAX(o.object_name) FROM all_objects o WHERE o.object_name IN (`+inList(len(chunk), 1)+`)
 AND (o.object_type IN ('FUNCTION','PROCEDURE','PACKAGE','TYPE','OPERATOR','LIBRARY')
  OR (o.object_type = 'SYNONYM' AND (EXISTS (SELECT 1 FROM all_synonyms s WHERE s.owner = o.owner AND s.synonym_name = o.object_name AND s.db_link IS NOT NULL)
   OR EXISTS (SELECT 1 FROM all_synonyms s JOIN all_objects t ON t.owner = s.table_owner AND t.object_name = s.table_name
      WHERE s.owner = o.owner AND s.synonym_name = o.object_name AND t.object_type IN ('FUNCTION','PROCEDURE','PACKAGE','TYPE','OPERATOR','LIBRARY')))))`, args...).Scan(&hit)
		if err != nil {
			return c.classify(err)
		}
		if hit.Valid {
			return fail(400, ErrQueryRejected, "function_not_allowed: un identificador de la consulta coincide con una función, procedimiento, paquete o tipo visibles (no se admiten llamadas sin paréntesis)")
		}
	}
	return nil
}

// ---------- errores ----------

var oraCodeMsg = map[int]struct {
	status int
	tag    string
	msg    string
}{
	1017:  {502, ErrAuthFailed, "el servidor rechazó las credenciales de la conexión"},
	28000: {502, ErrAuthFailed, "la cuenta del usuario técnico está bloqueada"},
	28001: {502, ErrAuthFailed, "la contraseña del usuario técnico ha caducado"},
	12514: {502, ErrTargetMismatch, "el servicio no existe en el servidor"},
	12505: {502, ErrTargetMismatch, "el SID no existe en el servidor"},
	12541: {502, ErrConnectFailed, "no hay un listener en el destino"},
	12545: {502, ErrConnectFailed, "no se pudo conectar con el destino"},
	12518: {502, ErrConnectFailed, "el listener no pudo atender la conexión"},
	12537: {502, ErrConnectionLost, "se perdió la conexión con el servidor"},
	3113:  {502, ErrConnectionLost, "se perdió la conexión con el servidor"},
	3114:  {502, ErrConnectionLost, "se perdió la conexión con el servidor"},
	3135:  {502, ErrConnectionLost, "se perdió la conexión con el servidor"},
	1013:  {504, ErrStmtTimeout, "la consulta fue interrumpida (tiempo máximo o cancelación)"},
	2393:  {504, ErrStmtTimeout, "se superó el límite de CPU por llamada del perfil del usuario"},
	1456:  {403, "read_only_violation", "la transacción es de solo lectura"},
	1031:  {403, "permission_denied", "privilegios insuficientes"},
	942:   {400, "query_error", "la tabla o vista no existe o no es accesible"},
	1652:  {502, "database_error", "error del servidor Oracle (ORA-01652)"},
}

// classifyConnect clasifica un fallo al ABRIR la conexión. Un plazo agotado aquí es connect_timeout, nunca
// statement_timeout: no se llegó a ejecutar nada. timedOut indica que venció el plazo de la apertura; go-ora puede
// devolver entonces un error de socket cerrado en lugar del del contexto.
func (c *Connector) classifyConnect(ctx context.Context, err error, timedOut bool) *connector.Failure {
	var ne net.Error
	switch {
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		return fail(499, ErrCanceled, "la consulta fue cancelada")
	case timedOut, errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return fail(504, ErrConnectTimeout, "se agotó el tiempo de conexión")
	}
	return c.classify(err)
}

// classify traduce un error a un rechazo público SIN reproducir texto del controlador (que puede citar host, usuario o DSN).
// Solo viaja un texto fijo y, para errores de consulta, el mensaje ORA-xxxxx de Oracle, depurado y acotado.
func (c *Connector) classify(err error) *connector.Failure {
	var ve *tls.CertificateVerificationError
	switch {
	case errors.As(err, &ve):
		return fail(502, ErrTLSFailed, "el certificado del servidor no es válido para esta conexión")
	case errors.Is(err, context.Canceled):
		return fail(499, ErrCanceled, "la consulta fue cancelada")
	case errors.Is(err, context.DeadlineExceeded):
		return fail(504, ErrStmtTimeout, "se superó el tiempo máximo de la consulta")
	}
	var oe *network.OracleError
	if errors.As(err, &oe) {
		if m, ok := oraCodeMsg[oe.ErrCode]; ok {
			return fail(m.status, m.tag, m.msg)
		}
		if oe.ErrCode >= 900 && oe.ErrCode < 1000 || oe.ErrCode == 1722 || oe.ErrCode >= 1400 && oe.ErrCode < 1500 || oe.ErrCode >= 1800 && oe.ErrCode < 1900 || oe.ErrCode == 6550 || oe.ErrCode == 904 || oe.ErrCode == 1427 {
			return fail(400, "query_error", c.oraMsg(oe))
		}
		return fail(502, "database_error", "error del servidor Oracle (ORA-"+fmt.Sprintf("%05d", oe.ErrCode)+")")
	}
	var ne net.Error
	low := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed), errors.Is(err, os.ErrDeadlineExceeded), strings.Contains(low, "bad connection"):
		return fail(502, ErrConnectionLost, "se perdió la conexión con el servidor")
	case strings.Contains(low, "unknown authority"), strings.Contains(low, "certificate"), strings.Contains(low, "x509"), strings.Contains(low, "tls:"):
		return fail(502, ErrTLSFailed, "no se pudo establecer TLS verificado con el servidor")
	case errors.As(err, &ne) && ne.Timeout():
		return fail(504, ErrConnectTimeout, "se agotó el tiempo de conexión")
	case strings.Contains(low, "refused"), strings.Contains(low, "no such host"), strings.Contains(low, "unreachable"):
		return fail(502, ErrConnectFailed, "no se pudo conectar con el servidor")
	case strings.Contains(low, "asn1"), strings.Contains(low, "pkcs12"), strings.Contains(low, "wallet"):
		return fail(503, ErrCredential, "el wallet de la conexión no se pudo abrir (¿contraseña o formato?)")
	}
	c.logf("Oracle: error no clasificado (%T)", err)
	return fail(502, ErrConnectFailed, "no se pudo conectar con el servidor")
}

func (c *Connector) oraMsg(oe *network.OracleError) string {
	m := oe.ErrMsg
	if m == "" {
		m = fmt.Sprintf("ORA-%05d", oe.ErrCode)
	}
	if i := strings.IndexByte(m, '\n'); i > 0 {
		m = m[:i]
	}
	m = c.red.Scrub(m)
	if len(m) > maxErrMsg {
		m = m[:maxErrMsg] + "…"
	}
	return m
}
