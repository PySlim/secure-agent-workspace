package postgres

// MIGRACIONES (SECEX-MIGRATE-001): un script SQL completo (DDL, DML, bloques DO) que se ejecuta con la credencial de
// ESCRITURA en UNA sola transacción: o se aplica entero o no se aplica nada.
//
// Garantías y LÍMITES (documentados, no absolutos):
//   - el control estático (CheckMigration) es una RED DE SEGURIDAD contra errores, no una frontera: rechaza el control de
//     transacciones, lo que no puede ejecutarse dentro de una transacción y lo que se sale de una migración (roles, bases,
//     tablespaces, ALTER SYSTEM, COPY, metacomandos de psql). NO inspecciona el SQL dinámico de un bloque DO o de una
//     función: la frontera real es el rol de escritura, que guardWrite exige sin superusuario, CREATEROLE, CREATEDB,
//     REPLICATION, BYPASSRLS ni roles de servidor;
//   - la transacción contiene los efectos DENTRO de la base; no deshace efectos externos (secuencias consumidas, NOTIFY,
//     llamadas de red de extensiones);
//   - si el script termina la transacción por su cuenta (no debería poder: se rechaza estáticamente) el resultado es
//     INDETERMINADO; si la conexión se pierde durante el COMMIT, también. Nunca se reintenta;
//   - una migración no se puede verificar automáticamente: la conciliación de una indeterminada la declara el operador.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
)

const (
	KindMigration = "migration"
	// EquivMigration: una migración indeterminada sin conciliar bloquea otra migración sobre la misma conexión.
	EquivMigration = "migration"

	MaxMigrationBytes      = 256 << 10
	MaxMigrationStatements = 500
	// MigrationStatementTimeoutMs: plazo por sentencia (un ALTER sobre una tabla grande tarda más que una lectura).
	// El lock_timeout es el de la conexión: una migración que espera un bloqueo falla pronto en vez de bloquear la aplicación.
	MigrationStatementTimeoutMs = 120000
	migrationTotalTimeout       = 10 * time.Minute

	CodeMigrationRejected = "migration_rejected"
	CodeTxEndedByScript   = "transaction_ended_by_script"
)

var migNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// MigrationRequest es lo que envía el agente.
type MigrationRequest struct {
	Name string `json:"name"`
	SQL  string `json:"sql"`
}

// MigrationPayload es la forma canónica e inmutable que se guarda, se revisa y se ejecuta.
type MigrationPayload struct {
	V          int           `json:"v"`
	Kind       string        `json:"kind"`
	Name       string        `json:"name"`
	SQL        string        `json:"sql"`
	SQLSHA256  string        `json:"sql_sha256"`
	Statements []string      `json:"statements"` // clase de cada sentencia («alter table», «comment on», «do»…)
	Warnings   []string      `json:"warnings"`
	Dest       Dest          `json:"dest"`
	Limits     MigrateLimits `json:"limits"`
}

type MigrateLimits struct {
	StatementTimeoutMs int `json:"statement_timeout_ms"`
	LockTimeoutMs      int `json:"lock_timeout_ms"`
}

func (p MigrationPayload) Canonical() []byte { b, _ := json.Marshal(p); return b }

// ParseMigrationPayload lee un payload guardado (estricto).
func ParseMigrationPayload(b []byte) (MigrationPayload, error) {
	var p MigrationPayload
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, err
	}
	if p.V != 1 || p.Kind != KindMigration {
		return p, errors.New("payload de migración no reconocido")
	}
	h := sha256.Sum256([]byte(p.SQL))
	if hex.EncodeToString(h[:]) != p.SQLSHA256 {
		return p, errors.New("el SQL no coincide con su hash")
	}
	return p, nil
}

// MigrationSummary resume la migración para el agente y la auditoría (sin el SQL).
func (p MigrationPayload) Summary() map[string]any {
	counts := map[string]int{}
	for _, s := range p.Statements {
		counts[s]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s×%d", k, counts[k]))
	}
	w := p.Warnings
	if w == nil {
		w = []string{}
	}
	return map[string]any{"op": KindMigration, "name": p.Name, "statements": len(p.Statements), "kinds": strings.Join(parts, ", "),
		"warnings": w, "sqlSHA256": p.SQLSHA256[:12]}
}

// MigrationReview es lo que ve el aprobador: el SQL COMPLETO, tal cual se ejecutará.
func (p MigrationPayload) Review() map[string]any {
	w := p.Warnings
	if w == nil {
		w = []string{}
	}
	return map[string]any{"op": KindMigration, "table": p.Name, "sql": p.SQL, "statements": len(p.Statements), "warnings": w}
}

// ---------- control estático ----------

type migStmt struct {
	words []string // palabras de nivel superior en minúsculas (fuera de cadenas, comentarios y cuerpos $$)
}

// splitMigration separa el script en sentencias por «;» de nivel superior, respetando comentarios (anidados), cadenas
// ('…', E'…' con escapes), identificadores entre comillas y cuerpos con signo de dólar ($$…$$, $tag$…$tag$).
func splitMigration(s string) ([]migStmt, error) {
	var out []migStmt
	cur := migStmt{}
	flush := func() {
		out = append(out, cur)
		cur = migStmt{}
	}
	nonEmpty := false
	i, n := 0, len(s)
	for i < n {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f':
			i++
		case c == '-' && i+1 < n && s[i+1] == '-':
			for i < n && s[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && s[i+1] == '*':
			depth := 1
			i += 2
			for i < n && depth > 0 {
				switch {
				case s[i] == '/' && i+1 < n && s[i+1] == '*':
					depth++
					i += 2
				case s[i] == '*' && i+1 < n && s[i+1] == '/':
					depth--
					i += 2
				default:
					i++
				}
			}
			if depth > 0 {
				return nil, errors.New("comentario sin cerrar")
			}
		case c == '\'':
			esc := i > 0 && (s[i-1] == 'e' || s[i-1] == 'E') && (i == 1 || !isWordByte(s[i-2]))
			j := i + 1
			closed := false
			for j < n {
				if esc && s[j] == '\\' {
					j += 2
					continue
				}
				if s[j] == '\'' {
					if j+1 < n && s[j+1] == '\'' {
						j += 2
						continue
					}
					closed = true
					j++
					break
				}
				j++
			}
			if !closed {
				return nil, errors.New("cadena sin cerrar")
			}
			nonEmpty = true
			i = j
		case c == '"':
			j := i + 1
			closed := false
			for j < n {
				if s[j] == '"' {
					if j+1 < n && s[j+1] == '"' {
						j += 2
						continue
					}
					closed = true
					j++
					break
				}
				j++
			}
			if !closed {
				return nil, errors.New("identificador entre comillas sin cerrar")
			}
			nonEmpty = true
			cur.words = append(cur.words, "\"")
			i = j
		case c == '$':
			// $n (parámetro) o $etiqueta$…$etiqueta$ (cuerpo); la etiqueta no empieza por dígito
			j := i + 1
			for j < n && isWordByte(s[j]) && s[j] != '$' {
				j++
			}
			if j < n && s[j] == '$' && (j == i+1 || !(s[i+1] >= '0' && s[i+1] <= '9')) {
				tag := s[i : j+1]
				end := strings.Index(s[j+1:], tag)
				if end < 0 {
					return nil, fmt.Errorf("cuerpo %s sin cerrar", tag)
				}
				i = j + 1 + end + len(tag)
				nonEmpty = true
				cur.words = append(cur.words, "$$")
				break
			}
			i = j
			nonEmpty = true
		case c == '\\':
			return nil, errors.New("los metacomandos de psql (\\i, \\set, \\c…) no se admiten: envíe solo SQL")
		case c == ';':
			if nonEmpty {
				flush()
			}
			nonEmpty = false
			i++
		case isWordByte(c) && !(c >= '0' && c <= '9'):
			j := i
			for j < n && (isWordByte(s[j]) || s[j] == '$') { // en PostgreSQL «$» forma parte de un identificador que no empieza por él
				j++
			}
			cur.words = append(cur.words, strings.ToLower(s[i:j]))
			nonEmpty = true
			i = j
		default:
			nonEmpty = true
			i++
		}
	}
	if nonEmpty {
		flush()
	}
	return out, nil
}

func isWordByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

func has(words []string, w string) bool {
	for _, x := range words {
		if x == w {
			return true
		}
	}
	return false
}

var (
	migDenyFirst = map[string]string{
		"begin": "control de transacción", "start": "control de transacción", "commit": "control de transacción", "end": "control de transacción",
		"rollback": "control de transacción", "abort": "control de transacción", "savepoint": "control de transacción", "release": "control de transacción",
		"prepare": "control de transacción", "vacuum": "no puede ejecutarse dentro de una transacción", "checkpoint": "operación de servidor",
		"load": "carga de bibliotecas", "copy": "COPY (archivos o programas del servidor)", "listen": "notificaciones de sesión", "unlisten": "notificaciones de sesión",
		"discard": "estado de sesión", "reassign": "cambio de propietario masivo", "security": "etiquetas de seguridad", "import": "esquemas externos",
		"declare": "cursores", "fetch": "cursores", "move": "cursores", "close": "cursores", "execute": "sentencias preparadas", "deallocate": "sentencias preparadas",
	}
	// objetos de servidor o de seguridad que no forman parte de una migración de esquema
	migDenyObjects = map[string]bool{"database": true, "role": true, "user": true, "group": true, "tablespace": true, "subscription": true,
		"publication": true, "server": true, "system": true, "event": true}
)

func describe(words []string) string {
	k := words[0]
	if (k == "set" || k == "reset") && len(words) > 2 && (words[1] == "local" || words[1] == "session") {
		return k + " " + words[2]
	}
	if len(words) > 1 {
		switch words[0] {
		case "create", "alter", "drop", "comment", "refresh", "insert", "set", "reset":
			nxt := words[1]
			if (nxt == "or" || nxt == "unique" || nxt == "materialized" || nxt == "if") && len(words) > 2 {
				// create or replace function, create unique index, drop materialized view…
				for _, w := range words[1:] {
					if !(w == "or" || w == "replace" || w == "unique" || w == "materialized" || w == "if" || w == "not" || w == "exists" || w == "temporary" || w == "temp") {
						nxt = w
						break
					}
				}
			}
			k += " " + nxt
		}
	}
	return k
}

// CheckMigration valida el script y devuelve la clase de cada sentencia y avisos para el revisor.
func CheckMigration(sql string) (stmts []string, warnings []string, err error) {
	if len(sql) == 0 || strings.TrimSpace(sql) == "" {
		return nil, nil, errors.New("la migración está vacía")
	}
	if len(sql) > MaxMigrationBytes {
		return nil, nil, fmt.Errorf("la migración supera %d KiB", MaxMigrationBytes>>10)
	}
	if err := checkVisible(sql); err != nil {
		return nil, nil, err
	}
	parts, err := splitMigration(sql)
	if err != nil {
		return nil, nil, err
	}
	if len(parts) == 0 {
		return nil, nil, errors.New("la migración no contiene sentencias")
	}
	if len(parts) > MaxMigrationStatements {
		return nil, nil, fmt.Errorf("demasiadas sentencias (máximo %d)", MaxMigrationStatements)
	}
	bad := func(i int, why string) error {
		return fmt.Errorf("sentencia %d (%s): %s", i+1, describe(parts[i].words), why)
	}
	for i, st := range parts {
		w := st.words
		if len(w) == 0 || w[0] == "\"" || w[0] == "$$" {
			return nil, nil, fmt.Errorf("sentencia %d: no empieza por una palabra clave SQL", i+1)
		}
		if why, deny := migDenyFirst[w[0]]; deny {
			return nil, nil, bad(i, "no se admite en una migración ("+why+"): el ejecutor ya abre y confirma la transacción")
		}
		switch w[0] {
		case "set", "reset":
			rest := w[1:]
			if len(rest) > 0 && (rest[0] == "local" || rest[0] == "session") {
				rest = rest[1:]
			}
			if len(rest) == 0 || (rest[0] != "search_path" && rest[0] != "constraints") {
				return nil, nil, bad(i, "solo se admite SET search_path o SET CONSTRAINTS (los plazos, el rol y la sesión los fija el ejecutor)")
			}
		case "create", "alter", "drop":
			obj := ""
			for _, x := range w[1:] {
				if x == "or" || x == "replace" || x == "unique" || x == "if" || x == "not" || x == "exists" {
					continue
				}
				obj = x
				break
			}
			if migDenyObjects[obj] || obj == "foreign" && len(w) > 2 && has(w, "data") || w[0] == "drop" && obj == "owned" {
				return nil, nil, bad(i, "los objetos de servidor y de seguridad (bases, roles, tablespaces, ALTER SYSTEM…) no forman parte de una migración")
			}
			if has(w, "concurrently") {
				return nil, nil, bad(i, "CONCURRENTLY no puede ejecutarse dentro de una transacción; use la forma sin CONCURRENTLY o aplíquelo un operador")
			}
		case "reindex":
			if has(w, "concurrently") || has(w, "system") || has(w, "database") {
				return nil, nil, bad(i, "REINDEX CONCURRENTLY, SYSTEM o DATABASE no se admiten en una migración")
			}
		case "grant", "revoke":
			if !has(w, "on") {
				return nil, nil, bad(i, "la concesión de pertenencia a roles no forma parte de una migración (solo GRANT/REVOKE … ON objeto)")
			}
		}
		d := describe(w)
		stmts = append(stmts, d)
		switch {
		case w[0] == "drop" && (len(w) < 2 || w[1] != "index"):
			warnings = append(warnings, fmt.Sprintf("sentencia %d: %s (elimina un objeto)", i+1, d))
		case w[0] == "truncate":
			warnings = append(warnings, fmt.Sprintf("sentencia %d: TRUNCATE (vacía tablas)", i+1))
		case (w[0] == "delete" || w[0] == "update") && !has(w, "where"):
			warnings = append(warnings, fmt.Sprintf("sentencia %d: %s sin WHERE de nivel superior", i+1, strings.ToUpper(w[0])))
		case w[0] == "alter" && has(w, "drop") && has(w, "column"):
			warnings = append(warnings, fmt.Sprintf("sentencia %d: %s con DROP COLUMN (pérdida de datos)", i+1, d))
		}
	}
	return stmts, warnings, nil
}

// checkVisible: lo que revisa una persona debe ser lo que se ejecuta. Se rechazan los caracteres que pueden ocultar o
// reordenar el texto en una terminal (controles, retorno de carro suelto, marcas de dirección bidireccional).
func checkVisible(sql string) error {
	if !utf8.ValidString(sql) {
		return errors.New("la migración debe estar en UTF-8")
	}
	for i, r := range sql {
		switch {
		case r == '\n' || r == '\t':
		case r == '\r' && i+1 < len(sql) && sql[i+1] == '\n':
		case r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0:
			return fmt.Errorf("la migración contiene un carácter de control (U+%04X) en el byte %d", r, i)
		case r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f || r == 0x061c:
			return fmt.Errorf("la migración contiene una marca de dirección de texto (U+%04X) en el byte %d", r, i)
		}
	}
	return nil
}

// ParseMigrationRequest valida la solicitud del agente (sin efectos).
func ParseMigrationRequest(raw []byte) (MigrationRequest, []string, []string, error) {
	var r MigrationRequest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, nil, nil, errors.New("solicitud no válida: se espera {\"name\":…, \"sql\":…}")
	}
	if !migNameRe.MatchString(r.Name) {
		return r, nil, nil, errors.New("nombre de migración no válido (minúsculas, dígitos, punto, guion y guion bajo; 1-64)")
	}
	st, w, err := CheckMigration(r.SQL)
	return r, st, w, err
}

// ---------- preparar ----------

// PrepareMigration valida el script y comprueba destino y rol de escritura en una transacción de SOLO LECTURA. No ejecuta nada.
func (c *Connector) PrepareMigration(ctx context.Context, t connector.Target, key connector.Secret, raw []byte) (connector.Prepared, *connector.Failure) {
	conn, f := c.writeConn(t)
	if f != nil {
		return connector.Prepared{}, f
	}
	req, stmts, warns, err := ParseMigrationRequest(raw)
	if err != nil {
		return connector.Prepared{}, fail(400, CodeMigrationRejected, err.Error())
	}
	lim := migLimits(conn)
	release, ok := c.acquire(conn.ID)
	if !ok {
		return connector.Prepared{}, fail(429, ErrBusy, "demasiadas operaciones simultáneas sobre esta conexión")
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, connectTimeout+30*time.Second)
	defer cancel()
	pc, f := c.connectAs(ctx, conn, conn.Write.User, false, key, lim)
	if f != nil {
		return connector.Prepared{}, f
	}
	defer closeQuiet(pc)
	tx, err := pc.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return connector.Prepared{}, c.classify(err)
	}
	defer func() {
		cc, cf := context.WithTimeout(context.Background(), 2*time.Second)
		defer cf()
		_ = tx.Rollback(cc)
	}()
	if f := c.guardWrite(ctx, tx, conn); f != nil {
		return connector.Prepared{}, f
	}
	h := sha256.Sum256([]byte(req.SQL))
	if warns == nil {
		warns = []string{}
	}
	p := MigrationPayload{V: 1, Kind: KindMigration, Name: req.Name, SQL: req.SQL, SQLSHA256: hex.EncodeToString(h[:]), Statements: stmts, Warnings: warns,
		Dest:   Dest{Database: conn.Database, SystemIdentifier: conn.SystemIdentifier},
		Limits: MigrateLimits{StatementTimeoutMs: lim.StatementTimeoutMs, LockTimeoutMs: lim.LockTimeoutMs}}
	return connector.Prepared{Kind: KindMigration, Body: p.Canonical(), EquivName: EquivMigration}, nil
}

func migLimits(conn connections.Connection) connections.Limits {
	lim := conn.Limits
	if lim.StatementTimeoutMs < MigrationStatementTimeoutMs {
		lim.StatementTimeoutMs = MigrationStatementTimeoutMs
	}
	return lim
}

func closeQuiet(pc *pgx.Conn) {
	cc, cf := context.WithTimeout(context.Background(), 2*time.Second)
	defer cf()
	_ = pc.Close(cc)
}

// ---------- ejecutar ----------

// executeMigration ejecuta EXACTAMENTE el script aprobado, una vez, en una transacción. ROLLBACK ante cualquier error.
func (c *Connector) executeMigration(ctx context.Context, t connector.Target, key connector.Secret, a connector.Approved) connector.Outcome {
	conn, f := c.writeConn(t)
	if f != nil {
		return c.failed(f.Tag)
	}
	p, err := ParseMigrationPayload(a.Body)
	if err != nil {
		return c.failed("invalid_payload")
	}
	if p.Dest.Database != conn.Database || p.Dest.SystemIdentifier != conn.SystemIdentifier {
		return c.failed(ErrTargetMismatch)
	}
	if _, _, err := CheckMigration(p.SQL); err != nil { // defensa en profundidad: la regla vigente es la que manda
		return c.failed(CodeMigrationRejected)
	}
	lim := migLimits(conn)
	if p.Limits.StatementTimeoutMs > 0 && p.Limits.StatementTimeoutMs < lim.StatementTimeoutMs {
		lim.StatementTimeoutMs = p.Limits.StatementTimeoutMs
	}
	if p.Limits.LockTimeoutMs > 0 && p.Limits.LockTimeoutMs < lim.LockTimeoutMs {
		lim.LockTimeoutMs = p.Limits.LockTimeoutMs
	}
	release, ok := c.acquire(conn.ID)
	if !ok {
		return c.failed(ErrBusy)
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, migrationTotalTimeout)
	defer cancel()
	pc, f := c.connectAs(ctx, conn, conn.Write.User, false, key, lim)
	if f != nil {
		return c.failed(f.Tag)
	}
	defer closeQuiet(pc)
	tx, err := pc.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return c.failed(c.classify(err).Tag)
	}
	committed := false
	defer func() {
		if !committed {
			cc, cf := context.WithTimeout(context.Background(), 2*time.Second)
			defer cf()
			_ = tx.Rollback(cc)
		}
	}()
	if f := c.guardWrite(ctx, tx, conn); f != nil {
		return c.failed(f.Tag)
	}
	// los nombres sin esquema del script se resuelven y se crean en los esquemas habilitados de la conexión
	// (solo en esta transacción)
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path', $1, true)`, migrationSearchPath(conn.Schemas)); err != nil {
		return c.failed(c.classify(err).Tag)
	}
	// el script completo, tal cual se aprobó, por el protocolo simple (admite varias sentencias y cuerpos $$)
	results, err := pc.PgConn().Exec(ctx, p.SQL).ReadAll()
	if err != nil {
		if pc.PgConn().TxStatus() == 'I' { // la transacción ya no existe: no se sabe qué quedó confirmado
			committed = true
			return connector.Outcome{Result: connector.Indeterminate, Code: CodeTxEndedByScript}
		}
		return c.failed(c.classify(err).Tag)
	}
	if st := pc.PgConn().TxStatus(); st != 'T' {
		committed = true // el script terminó la transacción: lo ejecutado pudo quedar confirmado
		return connector.Outcome{Result: connector.Indeterminate, Code: CodeTxEndedByScript}
	}
	affected := 0
	for _, r := range results {
		if r.Err != nil {
			return c.failed(c.classify(r.Err).Tag)
		}
		affected += int(r.CommandTag.RowsAffected())
	}
	if err := tx.Commit(ctx); err != nil {
		committed = true
		var pe *pgconn.PgError
		switch {
		case errors.Is(err, pgx.ErrTxCommitRollback):
			return c.failed(CodeCommitRolled)
		case errors.As(err, &pe):
			return c.failed(c.classify(err).Tag)
		default:
			return connector.Outcome{Result: connector.Indeterminate, Code: CodeCommitUnknown, ResultID: affected}
		}
	}
	committed = true
	return connector.Outcome{Result: connector.Executed, ResultID: affected}
}
