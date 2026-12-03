// Package oraguard es el CLASIFICADOR SQL conservador de LECTURA para Oracle (F5-D de v0.3.0).
//
// Es una capa SECUNDARIA: la defensa principal es el rol del motor (solo CREATE SESSION + SELECT sobre lo
// autorizado, sin EXECUTE sobre código de usuario, perfil con CPU_PER_CALL) que el conector comprueba antes de
// cada consulta. Este paquete añade una lista blanca de construcciones y funciones y extrae las referencias
// a tablas y los identificadores para que el conector las compruebe contra el catálogo REAL de Oracle
// (alcance, sinónimos, funciones sin paréntesis).
//
// Principio: ante la duda, se RECHAZA. No hay intento de «entender» todo Oracle SQL:
//   - una sola sentencia que empieza por SELECT o WITH (sin FUNCTION/PROCEDURE en WITH);
//   - sin DML, DDL, PL/SQL, CALL, ALTER SESSION, FOR UPDATE, INTO, sugerencias (hints);
//   - sin enlaces de base de datos (@), sin SQL dinámico, sin DBMS_*/UTL_*/SYS_* ni funciones fuera de la lista;
//   - FROM/JOIN solo con tablas o vistas ([esquema.]nombre) o subconsultas: sin TABLE(), LATERAL, XMLTABLE,
//     JSON_TABLE, PIVOT, MODEL, AS OF, SAMPLE, PARTITION(…);
//   - parámetros solo posicionales (:1, :2…), contiguos desde :1; sin variables de sustitución (&);
//   - literales alternativos q'…' denegados; cadenas y comentarios bien cerrados.
//
// Nada de lo que acepta este paquete garantiza por sí solo que la consulta sea inocua (p. ej. una vista concedida
// puede invocar código de su propietario): por eso el conector aplica además el rol de mínimo privilegio.
package oraguard

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	MaxSQLBytes = 16 << 10
	maxTokens   = 4000
	maxDepth    = 12
)

// Violation es un rechazo con código estable (apto para auditoría) y texto sin datos de la consulta.
type Violation struct{ Code, Msg string }

func (v *Violation) Error() string { return v.Code + ": " + v.Msg }

func deny(code, f string, a ...any) error { return &Violation{Code: code, Msg: fmt.Sprintf(f, a...)} }

// IsViolation extrae la violación de un error.
func IsViolation(err error) (*Violation, bool) {
	v, ok := err.(*Violation)
	return v, ok
}

// TableRef es una referencia a tabla o vista, con nombres ya resueltos (mayúsculas si no iban entre comillas).
type TableRef struct{ Owner, Name string }

// Query es el resultado de clasificar una consulta aceptada.
type Query struct {
	SQL    string     // sentencia a ejecutar (sin «;» final)
	Binds  int        // número de parámetros posicionales (:1..:N)
	Tables []TableRef // referencias a objetos (sin CTE ni DUAL)
	Idents []string   // identificadores sueltos que no son palabras del lenguaje (comprobación de colisión con funciones/paquetes)
}

type kind int

const (
	kIdent kind = iota
	kQuoted
	kNumber
	kString
	kBind
	kPunct
)

type token struct {
	k    kind
	s    string // mayúsculas para ident; contenido exacto para quoted
	pos  int
	call bool // seguido inmediatamente (salvo espacios) de «(»
}

func (t token) is(w string) bool { return t.k == kIdent && t.s == w }
func (t token) p(c string) bool  { return t.k == kPunct && t.s == c }

// ---------- léxico ----------

func isIdentStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}
func isIdentPart(c byte) bool {
	return isIdentStart(c) || c >= '0' && c <= '9' || c == '$' || c == '#'
}
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func tokenize(s string) ([]token, error) {
	var out []token
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f':
			i++
		case c == '-' && i+1 < len(s) && s[i+1] == '-':
			if i+2 < len(s) && s[i+2] == '+' {
				return nil, deny("hint_not_allowed", "no se admiten sugerencias (hints) del optimizador")
			}
			j := strings.IndexByte(s[i:], '\n')
			if j < 0 {
				i = len(s)
			} else {
				i += j
			}
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			if i+2 < len(s) && s[i+2] == '+' {
				return nil, deny("hint_not_allowed", "no se admiten sugerencias (hints) del optimizador")
			}
			j := strings.Index(s[i+2:], "*/")
			if j < 0 {
				return nil, deny("unterminated_comment", "comentario sin cerrar")
			}
			i += 2 + j + 2
		case c == '\'':
			j := i + 1
			for {
				if j >= len(s) {
					return nil, deny("unterminated_string", "cadena sin cerrar")
				}
				if s[j] == '\'' {
					if j+1 < len(s) && s[j+1] == '\'' {
						j += 2
						continue
					}
					break
				}
				j++
			}
			out = append(out, token{k: kString, s: s[i+1 : j], pos: i})
			i = j + 1
		case c == '"':
			j := strings.IndexByte(s[i+1:], '"')
			if j < 0 {
				return nil, deny("unterminated_identifier", "identificador entre comillas sin cerrar")
			}
			name := s[i+1 : i+1+j]
			if name == "" || len(name) > 128 || strings.ContainsAny(name, "\x00\r\n") {
				return nil, deny("bad_identifier", "identificador entre comillas no válido")
			}
			if i+2+j < len(s) && s[i+2+j] == '"' {
				return nil, deny("bad_identifier", "comillas dobles escapadas no admitidas")
			}
			out = append(out, token{k: kQuoted, s: name, pos: i})
			i += j + 2
		case isIdentStart(c):
			j := i
			for j < len(s) && isIdentPart(s[j]) {
				j++
			}
			w := s[i:j]
			if (w == "q" || w == "Q" || w == "nq" || w == "NQ") && j < len(s) && s[j] == '\'' {
				return nil, deny("alt_quote_not_allowed", "no se admiten literales q'…'")
			}
			if j-i > 128 {
				return nil, deny("bad_identifier", "identificador demasiado largo")
			}
			out = append(out, token{k: kIdent, s: strings.ToUpper(w), pos: i})
			i = j
		case isDigit(c) || c == '.' && i+1 < len(s) && isDigit(s[i+1]):
			j := i
			for j < len(s) && (isDigit(s[j]) || s[j] == '.') {
				j++
			}
			if j < len(s) && (s[j] == 'e' || s[j] == 'E') {
				k := j + 1
				if k < len(s) && (s[k] == '+' || s[k] == '-') {
					k++
				}
				if k < len(s) && isDigit(s[k]) {
					for k < len(s) && isDigit(s[k]) {
						k++
					}
					j = k
				}
			}
			if j < len(s) && (s[j] == 'f' || s[j] == 'F' || s[j] == 'd' || s[j] == 'D') {
				j++
			}
			if j < len(s) && isIdentPart(s[j]) {
				return nil, deny("bad_number", "literal numérico no válido")
			}
			out = append(out, token{k: kNumber, s: s[i:j], pos: i})
			i = j
		case c == ':':
			j := i + 1
			for j < len(s) && isDigit(s[j]) {
				j++
			}
			if j == i+1 || j < len(s) && isIdentPart(s[j]) {
				return nil, deny("named_bind_not_allowed", "solo se admiten parámetros posicionales :1, :2…")
			}
			out = append(out, token{k: kBind, s: s[i+1 : j], pos: i})
			i = j
		case strings.IndexByte("(),.;+-*/=<>!^~|%", c) >= 0:
			if i+1 < len(s) {
				switch two := s[i : i+2]; two {
				case "||", "<>", "!=", "<=", ">=", "^=", "~=":
					out = append(out, token{k: kPunct, s: two, pos: i})
					i += 2
					continue
				case "..":
					return nil, deny("bad_syntax", "sintaxis no admitida")
				}
			}
			out = append(out, token{k: kPunct, s: string(c), pos: i})
			i++
		case c == '@':
			return nil, deny("dblink_not_allowed", "no se admiten enlaces de base de datos (@)")
		case c == '&':
			return nil, deny("substitution_not_allowed", "no se admiten variables de sustitución (&)")
		default:
			return nil, deny("bad_character", "carácter no admitido en la consulta")
		}
		if len(out) > maxTokens {
			return nil, deny("too_complex", "consulta demasiado larga")
		}
	}
	for i := range out {
		if (out[i].k == kIdent || out[i].k == kQuoted) && i+1 < len(out) && out[i+1].p("(") {
			out[i].call = true
		}
	}
	return out, nil
}

// ---------- listas ----------

func setOf(w ...string) map[string]bool {
	m := make(map[string]bool, len(w))
	for _, x := range w {
		m[x] = true
	}
	return m
}

// denied: palabras que nunca pueden aparecer sueltas (el escape es entrecomillarlas, que sí se admite como identificador).
var denied = setOf(
	"INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "ALTER", "DROP", "TRUNCATE", "GRANT", "REVOKE", "CALL", "EXECUTE", "EXEC",
	"BEGIN", "DECLARE", "COMMIT", "ROLLBACK", "SAVEPOINT", "SET", "LOCK", "EXPLAIN", "ANALYZE", "RENAME", "COMMENT", "PURGE",
	"FLASHBACK", "AUDIT", "NOAUDIT", "ASSOCIATE", "DISASSOCIATE", "INTO", "FUNCTION", "PROCEDURE", "PACKAGE", "TRIGGER",
	"MODEL", "PIVOT", "UNPIVOT", "LATERAL", "SAMPLE", "VERSIONS", "SEARCH", "CYCLE", "WAIT", "NOWAIT",
	"SKIP", "LOCKED", "XMLTABLE", "JSON_TABLE", "TABLE", "CURRVAL", "NEXTVAL",
)

// structural: palabras del lenguaje (no son identificadores de objeto).
var structural = setOf(
	"SELECT", "FROM", "WHERE", "GROUP", "BY", "HAVING", "ORDER", "UNION", "ALL", "INTERSECT", "MINUS", "EXCEPT", "DISTINCT", "UNIQUE",
	"AS", "ON", "USING", "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "OUTER", "CROSS", "NATURAL", "AND", "OR", "NOT", "IN", "EXISTS",
	"ANY", "SOME", "BETWEEN", "LIKE", "ESCAPE", "IS", "NULL", "CASE", "WHEN", "THEN", "ELSE", "END", "ASC", "DESC", "NULLS", "FIRST",
	"LAST", "FETCH", "NEXT", "ROW", "ROWS", "ONLY", "OFFSET", "PERCENT", "TIES", "WITH", "OVER", "PARTITION", "RANGE", "UNBOUNDED",
	"PRECEDING", "FOLLOWING", "CURRENT", "KEEP", "WITHIN", "CONNECT", "START", "PRIOR", "NOCYCLE", "SIBLINGS",
	"DATE", "TIMESTAMP", "INTERVAL", "YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND", "TO", "ZONE", "TIME", "AT", "LOCAL",
	"ROWNUM", "ROWID", "LEVEL", "SYSDATE", "SYSTIMESTAMP", "CURRENT_DATE", "CURRENT_TIMESTAMP", "LOCALTIMESTAMP", "USER", "UID",
	"TRUE", "FALSE", "DUAL", "OF", "NUMBER", "VARCHAR2", "NVARCHAR2", "CHAR", "NCHAR", "VARCHAR", "INTEGER", "INT", "FLOAT",
	"BINARY_DOUBLE", "BINARY_FLOAT", "RAW", "CLOB", "NCLOB", "BLOB", "DECIMAL", "NUMERIC", "SMALLINT", "REAL", "DOUBLE", "PRECISION",
	"CHARACTER", "VARYING", "BYTE", "NAN", "INFINITE", "EMPTY", "FOR", "OVERFLOW", "BOTH", "LEADING", "TRAILING", "SHARE",
	"DENSE_RANK", "SUBPARTITION",
)

var typeNames = setOf("NUMBER", "VARCHAR2", "NVARCHAR2", "CHAR", "NCHAR", "VARCHAR", "FLOAT", "RAW", "TIMESTAMP", "DECIMAL", "NUMERIC", "DATE", "INTEGER", "INT", "BINARY_DOUBLE", "BINARY_FLOAT")

// allowedFuncs: funciones SQL integradas puras (lista blanca explícita). Cualquier otra llamada se deniega.
var allowedFuncs = setOf(
	"COUNT", "SUM", "AVG", "MIN", "MAX", "MEDIAN", "STDDEV", "VARIANCE", "LISTAGG",
	"UPPER", "LOWER", "INITCAP", "LENGTH", "LENGTHB", "SUBSTR", "INSTR", "REPLACE", "TRIM", "LTRIM", "RTRIM", "LPAD", "RPAD", "CONCAT",
	"TRANSLATE", "ASCII", "CHR", "SOUNDEX",
	"ABS", "CEIL", "FLOOR", "ROUND", "TRUNC", "MOD", "REMAINDER", "POWER", "SQRT", "SIGN", "EXP", "LN", "LOG", "GREATEST", "LEAST", "BITAND",
	"NVL", "NVL2", "COALESCE", "NULLIF", "DECODE", "CAST", "EXTRACT",
	"TO_CHAR", "TO_NUMBER", "TO_DATE", "TO_TIMESTAMP", "TO_TIMESTAMP_TZ", "TO_YMINTERVAL", "TO_DSINTERVAL", "TO_NCHAR",
	"ADD_MONTHS", "MONTHS_BETWEEN", "LAST_DAY", "NEXT_DAY", "NUMTOYMINTERVAL", "NUMTODSINTERVAL",
	"ROW_NUMBER", "RANK", "DENSE_RANK", "NTILE", "LAG", "LEAD", "FIRST_VALUE", "LAST_VALUE", "CUME_DIST", "PERCENT_RANK",
	"REGEXP_LIKE", "REGEXP_SUBSTR", "REGEXP_INSTR", "REGEXP_REPLACE", "REGEXP_COUNT",
	"RAWTOHEX", "HEXTORAW",
)

// ---------- análisis ----------

// Check clasifica una consulta de lectura. Devuelve la consulta normalizada y lo que el conector debe comprobar
// contra el catálogo de Oracle, o una *Violation.
func Check(sql string) (Query, error) {
	if len(sql) > MaxSQLBytes {
		return Query{}, deny("too_long", "la consulta supera %d bytes", MaxSQLBytes)
	}
	if strings.TrimSpace(sql) == "" {
		return Query{}, deny("empty", "consulta vacía")
	}
	toks, err := tokenize(sql)
	if err != nil {
		return Query{}, err
	}
	text := sql
	// un único «;» final se tolera y se retira; cualquier otro es una segunda sentencia
	if n := len(toks); n > 0 && toks[n-1].p(";") {
		text = strings.TrimRight(sql[:toks[n-1].pos], " \t\r\n")
		toks = toks[:n-1]
	}
	if len(toks) == 0 {
		return Query{}, deny("empty", "consulta vacía")
	}
	for _, t := range toks {
		if t.p(";") {
			return Query{}, deny("multiple_statements", "solo se admite una sentencia")
		}
	}
	if !(toks[0].is("SELECT") || toks[0].is("WITH")) {
		return Query{}, deny("not_select", "solo se admiten consultas que empiezan por SELECT o WITH")
	}
	a := &analyzer{toks: toks, ctes: map[string]bool{}, seenId: map[string]bool{}}
	if err := a.run(); err != nil {
		return Query{}, err
	}
	seen := map[int]bool{}
	max := 0
	for _, t := range toks {
		if t.k == kBind {
			n, _ := strconv.Atoi(t.s)
			if n < 1 || n > 64 {
				return Query{}, deny("bad_bind", "parámetro posicional fuera de rango (:1 a :64)")
			}
			seen[n] = true
			if n > max {
				max = n
			}
		}
	}
	for i := 1; i <= max; i++ {
		if !seen[i] {
			return Query{}, deny("bad_bind", "los parámetros posicionales deben ser contiguos desde :1")
		}
	}
	return Query{SQL: text, Binds: max, Tables: a.tables, Idents: a.idents}, nil
}

type analyzer struct {
	toks   []token
	tables []TableRef
	idents []string
	ctes   map[string]bool
	seenId map[string]bool
}

type frame struct {
	fromActive bool // dentro de la lista FROM de este nivel
	expectRef  bool // se espera una referencia de tabla
	isQuery    bool // el nivel es una consulta (no los paréntesis de una función)
}

func (a *analyzer) addIdent(s string) {
	if !a.seenId[s] {
		a.seenId[s] = true
		a.idents = append(a.idents, s)
	}
}

func nameOf(t token) string { return t.s } // ident: mayúsculas; quoted: exacto

func (a *analyzer) run() error {
	toks := a.toks
	stack := []*frame{{}}
	top := func() *frame { return stack[len(stack)-1] }
	i := 0
	if toks[0].is("WITH") { // cabecera WITH: nombre [(cols)] AS ( consulta ) {, …} SELECT
		i = 1
		if i < len(toks) && (toks[i].is("FUNCTION") || toks[i].is("PROCEDURE")) {
			return deny("plsql_not_allowed", "no se admiten funciones ni procedimientos en WITH")
		}
		for {
			if i >= len(toks) || toks[i].k != kIdent && toks[i].k != kQuoted {
				return deny("unsupported_with", "cláusula WITH no reconocida")
			}
			name := toks[i]
			if name.k == kIdent && (structural[name.s] || denied[name.s]) {
				return deny("unsupported_with", "cláusula WITH no reconocida")
			}
			i++
			if i < len(toks) && toks[i].p("(") { // lista de columnas
				for i < len(toks) && !toks[i].p(")") {
					i++
				}
				i++
			}
			if i+1 >= len(toks) || !toks[i].is("AS") || !toks[i+1].p("(") {
				return deny("unsupported_with", "cláusula WITH no reconocida")
			}
			end, err := matchParen(toks, i+1)
			if err != nil {
				return err
			}
			inner := &analyzer{toks: toks[i+2 : end], ctes: a.ctes, seenId: a.seenId}
			if len(inner.toks) == 0 || !inner.toks[0].is("SELECT") {
				return deny("unsupported_with", "la definición de un WITH debe ser una consulta SELECT")
			}
			if err := inner.run(); err != nil {
				return err
			}
			a.ctes[name.s] = true // se declara DESPUÉS de analizar su cuerpo (una CTE no se ve a sí misma sin RECURSIVE)
			a.tables = append(a.tables, inner.tables...)
			a.idents = append(a.idents, inner.idents...)
			i = end + 1
			if i < len(toks) && toks[i].p(",") {
				i++
				continue
			}
			break
		}
		if i >= len(toks) || !toks[i].is("SELECT") {
			return deny("unsupported_with", "tras WITH debe venir SELECT")
		}
	}
	top().isQuery = true
	for ; i < len(toks); i++ {
		t := toks[i]
		f := top()
		if f.expectRef && !(t.p("(") || t.k == kIdent || t.k == kQuoted) {
			return deny("from_not_allowed", "referencia de tabla no válida")
		}
		switch {
		case t.p("("):
			if len(stack) >= maxDepth {
				return deny("too_complex", "demasiado anidamiento")
			}
			nf := &frame{}
			if f.expectRef { // (subconsulta) en FROM
				if i+1 >= len(toks) || !toks[i+1].is("SELECT") {
					return deny("from_not_allowed", "en FROM solo se admiten tablas, vistas o subconsultas")
				}
				f.expectRef = false
			}
			if i+1 < len(toks) && toks[i+1].is("SELECT") {
				nf.isQuery = true
			} else if i+1 < len(toks) && toks[i+1].is("WITH") {
				return deny("unsupported_with", "WITH anidado no admitido")
			}
			stack = append(stack, nf)
		case t.p(")"):
			if len(stack) == 1 {
				return deny("bad_syntax", "paréntesis desbalanceados")
			}
			stack = stack[:len(stack)-1]
			// alias opcional tras una subconsulta: lo consume el bucle como identificador suelto (inocuo)
		case t.p(","):
			if f.fromActive && f.isQuery {
				f.expectRef = true
			}
		case t.k == kIdent && denied[t.s]:
			return deny("keyword_not_allowed", "palabra no admitida en consultas de solo lectura: %s", t.s)
		case t.k == kIdent && (strings.HasPrefix(t.s, "DBMS_") || strings.HasPrefix(t.s, "UTL_") || strings.HasPrefix(t.s, "SYS_") || strings.HasPrefix(t.s, "DBA_") ||
			strings.HasPrefix(t.s, "V$") || strings.HasPrefix(t.s, "GV$") || t.s == "SYS" || t.s == "XMLTYPE"):
			return deny("package_not_allowed", "no se admiten objetos del sistema (DBMS_*, UTL_*, SYS…)")
		case f.expectRef: // t es ident o quoted
			n, err := a.parseRef(toks, i, f)
			if err != nil {
				return err
			}
			i = n
		case t.is("FROM") && f.isQuery:
			f.fromActive, f.expectRef = true, true
		case t.is("JOIN") && f.isQuery:
			if !f.fromActive {
				return deny("bad_syntax", "JOIN fuera de FROM")
			}
			f.expectRef = true
		case t.k == kIdent && (t.s == "WHERE" || t.s == "GROUP" || t.s == "HAVING" || t.s == "ORDER" || t.s == "UNION" || t.s == "INTERSECT" || t.s == "MINUS" || t.s == "EXCEPT" || t.s == "CONNECT" || t.s == "START" || t.s == "FETCH" || t.s == "OFFSET"):
			f.fromActive = false
			if t.s == "UNION" || t.s == "INTERSECT" || t.s == "MINUS" || t.s == "EXCEPT" {
				j := i + 1
				if j < len(toks) && (toks[j].is("ALL") || toks[j].is("DISTINCT")) {
					j++
				}
				if j >= len(toks) || !toks[j].is("SELECT") {
					return deny("bad_syntax", "tras un operador de conjuntos debe venir SELECT")
				}
			}
		case t.is("FOR"):
			if i+1 < len(toks) && toks[i+1].is("UPDATE") {
				return deny("for_update_not_allowed", "FOR UPDATE no está permitido")
			}
			return deny("bad_syntax", "construcción FOR no admitida")
		case t.k == kIdent && t.call:
			if err := a.checkCall(toks, i); err != nil {
				return err
			}
		case t.k == kQuoted && t.call:
			return deny("function_not_allowed", "no se admiten llamadas a funciones con nombre entre comillas")
		case t.k == kIdent:
			if !structural[t.s] {
				a.addIdent(t.s)
			}
		case t.k == kQuoted:
			a.addIdent(t.s)
		}
	}
	if len(stack) != 1 {
		return deny("bad_syntax", "paréntesis desbalanceados")
	}
	return nil
}

func matchParen(toks []token, open int) (int, error) {
	d := 0
	for j := open; j < len(toks); j++ {
		switch {
		case toks[j].p("("):
			d++
		case toks[j].p(")"):
			d--
			if d == 0 {
				return j, nil
			}
		}
	}
	return 0, deny("bad_syntax", "paréntesis desbalanceados")
}

// checkCall: toda llamada «nombre(» debe ser una función integrada de la lista blanca (o un tipo tras CAST…AS,
// o una palabra estructural como IN/EXISTS/OVER seguida de paréntesis).
func (a *analyzer) checkCall(toks []token, i int) error {
	t := toks[i]
	if i > 0 && toks[i-1].p(".") {
		return deny("function_not_allowed", "no se admiten llamadas a funciones o paquetes con nombre calificado")
	}
	if typeNames[t.s] {
		if i > 0 && toks[i-1].is("AS") {
			return nil // CAST(x AS NUMBER(10,2))
		}
		if i > 0 && toks[i-1].k == kPunct && toks[i-1].s == "," || t.s == "DATE" || t.s == "TIMESTAMP" {
			return deny("function_not_allowed", "uso no admitido de %s(", t.s)
		}
	}
	if structural[t.s] && !typeNames[t.s] {
		return nil // IN (, EXISTS (, OVER (, AND (, USING (, DAY(2)…
	}
	if !allowedFuncs[t.s] {
		return deny("function_not_allowed", "función no autorizada: %s", clip(t.s))
	}
	return nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// parseRef lee una referencia de tabla a partir de toks[i] y devuelve el índice del último token consumido.
func (a *analyzer) parseRef(toks []token, i int, f *frame) (int, error) {
	f.expectRef = false
	first := toks[i]
	if first.k == kIdent && structural[first.s] && first.s != "DUAL" {
		return 0, deny("from_not_allowed", "referencia de tabla no válida")
	}
	owner, name := "", nameOf(first)
	j := i
	if j+1 < len(toks) && toks[j+1].p(".") {
		if j+2 >= len(toks) || toks[j+2].k != kIdent && toks[j+2].k != kQuoted {
			return 0, deny("from_not_allowed", "referencia de tabla no válida")
		}
		owner, name = name, nameOf(toks[j+2])
		j += 2
		if j+1 < len(toks) && toks[j+1].p(".") {
			return 0, deny("from_not_allowed", "nombres con más de dos partes no admitidos")
		}
	}
	if j+1 < len(toks) && toks[j+1].p("(") {
		return 0, deny("from_not_allowed", "en FROM no se admiten funciones de tabla")
	}
	if j+1 < len(toks) {
		n := toks[j+1]
		if n.is("PARTITION") || n.is("SUBPARTITION") || n.is("SAMPLE") || n.is("VERSIONS") || n.is("PIVOT") || n.is("UNPIVOT") || n.is("MODEL") {
			return 0, deny("from_not_allowed", "construcción de FROM no admitida (%s)", n.s)
		}
	}
	isDual := owner == "" && first.k == kIdent && name == "DUAL"
	isCTE := owner == "" && first.k == kIdent && a.ctes[name]
	if !isCTE && !isDual {
		a.tables = append(a.tables, TableRef{Owner: owner, Name: name})
	}
	// alias opcional (AS alias | alias)
	k := j + 1
	if k < len(toks) && toks[k].is("AS") {
		if k+1 < len(toks) && toks[k+1].is("OF") {
			return 0, deny("from_not_allowed", "AS OF no admitido")
		}
		k++
	}
	if k < len(toks) && (toks[k].k == kQuoted || toks[k].k == kIdent && !structural[toks[k].s] && !denied[toks[k].s]) {
		j = k
	}
	return j, nil
}
