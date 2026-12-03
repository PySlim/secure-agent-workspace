// Package sqlguard es el CLASIFICADOR SQL del conector PostgreSQL de solo lectura (F3).
//
// IMPORTANTE — qué es y qué NO es:
//
// Es una defensa SECUNDARIA y CONSERVADORA: rechaza todo lo que no puede verificar con seguridad
// (se prefieren falsos positivos). NO es una garantía de ausencia de efectos secundarios y NO
// sustituye a las defensas del motor, que son las que mandan: rol sin privilegios de escritura,
// transacción READ ONLY, cursor (DECLARE CURSOR rechaza CTE con escritura), protocolo extendido
// (una sola sentencia por Parse), tiempos máximos, límites de filas y bytes.
//
// Lo que hace:
//   - tokeniza como PostgreSQL (comentarios anidados, cadenas, identificadores entre comillas,
//     parámetros $n) y NO usa expresiones regulares sobre el texto crudo;
//   - exige UNA sola sentencia (un «;» final se admite y se descarta);
//   - la sentencia debe empezar por SELECT, WITH, VALUES o TABLE (precedidos solo de «(»);
//   - deniega palabras clave de escritura, DDL, control de transacciones y de sesión, SELECT … INTO
//     y bloqueos de filas (FOR UPDATE/SHARE…);
//   - deniega las construcciones ambiguas: cadenas con escapes (E'…', U&'…'), cadenas con signo
//     de dólar ($$…$$, $tag$…$tag$), caracteres de control, texto no UTF-8;
//   - deniega TODA llamada a función que no esté en una lista blanca explícita de funciones puras
//     (sin efectos ni lectura de archivos/red/estado de sesión); las llamadas calificadas
//     (esquema.función) o entre comillas se rechazan siempre.
//
// Una consulta rechazada se puede reescribir; una aceptada NO se considera segura por ese solo hecho.
package sqlguard

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	MaxSQLBytes = 64 << 10
	MaxTokens   = 8000
	MaxDepth    = 24
	MaxParams   = 32
)

// Códigos de rechazo (estables; se muestran al agente y se auditan).
const (
	CodeEmpty          = "empty"
	CodeTooLong        = "too_long"
	CodeBadEncoding    = "bad_encoding"
	CodeBadToken       = "bad_token"
	CodeUnbalanced     = "unbalanced"
	CodeMultiStatement = "multiple_statements"
	CodeNotSelect      = "not_a_query"
	CodeForbiddenWord  = "forbidden_keyword"
	CodeFunction       = "function_not_allowed"
	CodeAmbiguous      = "ambiguous_construct"
	CodeParams         = "bad_parameters"
)

// Violation es un rechazo con código y mensaje (sin eco del texto SQL completo).
type Violation struct {
	Code string
	Msg  string
}

func (v *Violation) Error() string { return v.Code + ": " + v.Msg }

func deny(code, f string, a ...any) error { return &Violation{Code: code, Msg: fmt.Sprintf(f, a...)} }

// Result es una sentencia aceptada.
type Result struct {
	SQL        string // la sentencia sin el «;» final
	ParamCount int    // mayor $n usado (los parámetros deben ser exactamente $1…$n)
}

type kind int

const (
	tIdent kind = iota // palabra sin comillas (clave o identificador)
	tQIdent
	tString
	tNumber
	tParam
	tPunct // ( ) [ ] , ; . :
	tOp
)

type token struct {
	k kind
	s string // para tIdent en minúsculas
}

var forbidden = map[string]bool{
	"into": true, "insert": true, "update": true, "delete": true, "merge": true, "returning": true, "copy": true,
	"call": true, "do": true, "set": true, "reset": true, "truncate": true, "create": true, "alter": true, "drop": true,
	"grant": true, "revoke": true, "vacuum": true, "analyze": true, "analyse": true, "cluster": true, "reindex": true, "refresh": true,
	"listen": true, "notify": true, "unlisten": true, "lock": true, "load": true, "discard": true, "prepare": true,
	"execute": true, "deallocate": true, "declare": true, "savepoint": true, "commit": true, "rollback": true,
	"begin": true, "abort": true, "checkpoint": true, "explain": true, "show": true, "import": true, "security": true,
	"comment": true, "reassign": true, "owned": true,
}

// structural: palabras (con o sin paréntesis detrás) que no son llamadas a función.
var structural = setOf(
	"select", "from", "where", "group", "by", "having", "order", "limit", "offset", "fetch", "union", "intersect", "except",
	"all", "any", "some", "in", "not", "and", "or", "as", "on", "using", "join", "inner", "left", "right", "full", "outer",
	"cross", "natural", "lateral", "with", "recursive", "values", "table", "exists", "array", "row", "case", "when", "then",
	"else", "end", "is", "between", "like", "ilike", "similar", "to", "over", "filter", "partition", "within", "distinct",
	"on", "rows", "range", "groups", "unbounded", "preceding", "following", "current", "asc", "desc", "nulls", "first", "last",
	"escape", "collate", "at", "zone", "only", "ties", "cast", "coalesce", "nullif", "greatest", "least", "extract", "position",
	"substring", "overlay", "trim", "interval", "true", "false", "null", "unknown", "symmetric", "asymmetric", "ordinality",
)

// typeNames: tipos con modificadores entre paréntesis (numeric(10,2), varchar(20)…).
var typeNames = setOf("numeric", "decimal", "varchar", "char", "character", "bpchar", "timestamp", "timestamptz", "time", "timetz", "bit", "varbit", "float", "interval")

// allowedFuncs: lista blanca de funciones puras (sin efectos secundarios ni acceso a archivos, red o
// estado de sesión). Cualquier otra llamada se deniega. Añadir una función exige revisarla.
var allowedFuncs = setOf(
	// numéricas
	"abs", "ceil", "ceiling", "floor", "round", "trunc", "sign", "sqrt", "cbrt", "power", "exp", "ln", "log", "log10", "mod", "div", "pi",
	"degrees", "radians", "sin", "cos", "tan", "width_bucket",
	// texto
	"length", "char_length", "character_length", "octet_length", "bit_length", "lower", "upper", "initcap", "btrim", "ltrim", "rtrim",
	"lpad", "rpad", "left", "right", "substr", "replace", "translate", "split_part", "string_to_array", "array_to_string", "concat",
	"concat_ws", "format", "repeat", "reverse", "strpos", "regexp_replace", "regexp_match", "regexp_matches", "regexp_split_to_array",
	"regexp_split_to_table", "md5", "encode", "decode", "ascii", "chr", "to_char", "to_number", "to_date", "to_timestamp", "quote_ident",
	"quote_literal", "starts_with", "unistr",
	// fecha y hora
	"date_trunc", "date_part", "age", "now", "make_date", "make_time", "make_timestamp", "make_timestamptz", "make_interval",
	"justify_days", "justify_hours", "justify_interval", "timezone", "isfinite", "clock_timestamp", "statement_timestamp", "transaction_timestamp",
	// agregación y ventana
	"count", "sum", "avg", "min", "max", "bool_and", "bool_or", "every", "array_agg", "string_agg", "json_agg", "jsonb_agg",
	"json_object_agg", "jsonb_object_agg", "bit_and", "bit_or", "stddev", "stddev_pop", "stddev_samp", "variance", "var_pop", "var_samp",
	"corr", "mode", "percentile_cont", "percentile_disc", "row_number", "rank", "dense_rank", "percent_rank", "cume_dist", "ntile",
	"lag", "lead", "first_value", "last_value", "nth_value",
	// arreglos
	"array_length", "array_dims", "array_upper", "array_lower", "array_position", "array_positions", "array_cat", "array_append",
	"array_prepend", "array_remove", "array_replace", "cardinality", "unnest", "generate_series", "generate_subscripts",
	// json
	"json_build_object", "jsonb_build_object", "json_build_array", "jsonb_build_array", "json_array_length", "jsonb_array_length",
	"jsonb_each", "jsonb_each_text", "json_each", "json_each_text", "jsonb_object_keys", "json_object_keys", "jsonb_typeof", "json_typeof",
	"jsonb_extract_path", "jsonb_extract_path_text", "json_extract_path", "json_extract_path_text", "jsonb_pretty", "row_to_json",
	"to_json", "to_jsonb", "jsonb_set", "jsonb_strip_nulls", "json_strip_nulls", "jsonb_array_elements", "jsonb_array_elements_text",
	"json_array_elements", "json_array_elements_text", "jsonb_path_exists", "jsonb_path_query", "jsonb_path_query_array", "jsonb_path_query_first",
	// misc inocuas
	"current_database", "current_schema", "version", "gen_random_uuid", "num_nonnulls", "num_nulls",
)

func setOf(w ...string) map[string]bool {
	m := make(map[string]bool, len(w))
	for _, x := range w {
		m[x] = true
	}
	return m
}

// AllowedFunction informa si una función está en la lista blanca (para documentación y pruebas).
func AllowedFunction(name string) bool { return allowedFuncs[strings.ToLower(name)] }

func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
func isIdentPart(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' || c == '$' }
func isDigit(c byte) bool     { return c >= '0' && c <= '9' }

const opChars = "+-*/<>=~!@#%^&|`?"

func tokenize(s string) ([]token, error) {
	var out []token
	i, n := 0, len(s)
	for i < n {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f':
			i++
		case c == '-' && i+1 < n && s[i+1] == '-': // comentario de línea
			for i < n && s[i] != '\n' && s[i] != '\r' {
				i++
			}
		case c == '/' && i+1 < n && s[i+1] == '*': // comentario de bloque, ANIDADO como en PostgreSQL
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
				return nil, deny(CodeUnbalanced, "comentario sin cerrar")
			}
		case c == '\'':
			if i > 0 && isPrefixDanger(s, i) {
				return nil, deny(CodeAmbiguous, "no se admiten cadenas con escapes (E'…') ni Unicode (U&'…')")
			}
			j := i + 1
			closed := false
			for j < n {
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
				return nil, deny(CodeUnbalanced, "cadena sin cerrar")
			}
			out = append(out, token{k: tString})
			i = j
		case c == '"':
			if i > 0 && isPrefixDanger(s, i) {
				return nil, deny(CodeAmbiguous, "no se admiten identificadores Unicode (U&\"…\")")
			}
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
			if !closed || j-i <= 2 {
				return nil, deny(CodeUnbalanced, "identificador entre comillas vacío o sin cerrar")
			}
			out = append(out, token{k: tQIdent})
			i = j
		case c == '$':
			j := i + 1
			if j < n && isDigit(s[j]) {
				for j < n && isDigit(s[j]) {
					j++
				}
				out = append(out, token{k: tParam, s: s[i+1 : j]})
				i = j
				break
			}
			return nil, deny(CodeAmbiguous, "no se admiten cadenas con signo de dólar ($$…$$ ni $etiqueta$…); use parámetros $1, $2…")
		case isDigit(c) || c == '.' && i+1 < n && isDigit(s[i+1]):
			j := i
			for j < n && (isDigit(s[j]) || s[j] == '.' || s[j] == '_' || isIdentStart(s[j]) && s[j] < 0x80 || (s[j] == '+' || s[j] == '-') && j > i && (s[j-1] == 'e' || s[j-1] == 'E')) {
				if s[j] == '.' && j+1 < n && s[j+1] == '.' { // 1..2 no existe, pero evita comerse operadores
					break
				}
				j++
			}
			out = append(out, token{k: tNumber})
			i = j
		case isIdentStart(c):
			j := i
			for j < n && isIdentPart(s[j]) {
				j++
			}
			out = append(out, token{k: tIdent, s: strings.ToLower(s[i:j])})
			i = j
		case c == '(' || c == ')' || c == '[' || c == ']' || c == ',' || c == ';' || c == '.':
			out = append(out, token{k: tPunct, s: string(c)})
			i++
		case c == ':':
			if i+1 < n && s[i+1] == ':' {
				out = append(out, token{k: tPunct, s: "::"})
				i += 2
			} else {
				out = append(out, token{k: tPunct, s: ":"})
				i++
			}
		case strings.IndexByte(opChars, c) >= 0:
			j := i
			for j < n && strings.IndexByte(opChars, s[j]) >= 0 {
				if s[j] == '-' && j+1 < n && s[j+1] == '-' || s[j] == '/' && j+1 < n && s[j+1] == '*' {
					break // un comentario termina el operador
				}
				j++
			}
			if j == i { // el operador empieza justo en un comentario: ya tratado arriba
				return nil, deny(CodeBadToken, "operador no válido")
			}
			out = append(out, token{k: tOp, s: s[i:j]})
			i = j
		default:
			return nil, deny(CodeBadToken, "carácter no admitido en posición %d", i)
		}
		if len(out) > MaxTokens {
			return nil, deny(CodeTooLong, "demasiados elementos (máximo %d)", MaxTokens)
		}
	}
	return out, nil
}

// isPrefixDanger: ¿la comilla en s[i] va precedida inmediatamente de E, e, U& o u&?
func isPrefixDanger(s string, i int) bool {
	if i >= 1 {
		p := s[i-1]
		if (p == 'e' || p == 'E') && (i == 1 || !isIdentPart(s[i-2])) {
			return true
		}
	}
	if i >= 2 && s[i-1] == '&' && (s[i-2] == 'u' || s[i-2] == 'U') && (i == 2 || !isIdentPart(s[i-3])) {
		return true
	}
	return false
}

// Check valida una sentencia y devuelve la versión que puede ejecutarse.
func Check(sql string) (Result, error) {
	if len(sql) > MaxSQLBytes {
		return Result{}, deny(CodeTooLong, "la consulta supera %d bytes", MaxSQLBytes)
	}
	if !utf8.ValidString(sql) {
		return Result{}, deny(CodeBadEncoding, "la consulta debe ser UTF-8 válido")
	}
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		if c == 0 || c < 0x20 && c != '\t' && c != '\n' && c != '\r' && c != '\f' || c == 0x7f {
			return Result{}, deny(CodeBadEncoding, "caracteres de control no admitidos")
		}
	}
	toks, err := tokenize(sql)
	if err != nil {
		return Result{}, err
	}
	if len(toks) == 0 {
		return Result{}, deny(CodeEmpty, "consulta vacía")
	}
	// sentencia única: un «;» solo puede ser el último token
	trailing := false
	for i, t := range toks {
		if t.k == tPunct && t.s == ";" {
			if i != len(toks)-1 {
				return Result{}, deny(CodeMultiStatement, "se admite una sola sentencia")
			}
			trailing = true
		}
	}
	if trailing {
		toks = toks[:len(toks)-1]
		if len(toks) == 0 {
			return Result{}, deny(CodeEmpty, "consulta vacía")
		}
	}
	// paréntesis balanceados y profundidad acotada
	depth, bracket := 0, 0
	for _, t := range toks {
		if t.k != tPunct {
			continue
		}
		switch t.s {
		case "(":
			depth++
			if depth > MaxDepth {
				return Result{}, deny(CodeTooLong, "anidamiento excesivo")
			}
		case ")":
			depth--
		case "[":
			bracket++
		case "]":
			bracket--
		}
		if depth < 0 || bracket < 0 {
			return Result{}, deny(CodeUnbalanced, "paréntesis o corchetes desbalanceados")
		}
	}
	if depth != 0 || bracket != 0 {
		return Result{}, deny(CodeUnbalanced, "paréntesis o corchetes desbalanceados")
	}
	// primera palabra: SELECT, WITH, VALUES o TABLE (admite «(» delante)
	k := 0
	for k < len(toks) && toks[k].k == tPunct && toks[k].s == "(" {
		k++
	}
	if k >= len(toks) || toks[k].k != tIdent || !(toks[k].s == "select" || toks[k].s == "with" || toks[k].s == "values" || toks[k].s == "table") {
		return Result{}, deny(CodeNotSelect, "solo se admiten consultas que empiecen por SELECT, WITH, VALUES o TABLE")
	}
	maxParam := 0
	seenParam := map[int]bool{}
	for i, t := range toks {
		switch t.k {
		case tParam:
			v, err := strconv.Atoi(t.s)
			if err != nil || v < 1 || v > MaxParams {
				return Result{}, deny(CodeParams, "parámetro $%s fuera de rango (1-%d)", trunc(t.s), MaxParams)
			}
			seenParam[v] = true
			if v > maxParam {
				maxParam = v
			}
		case tIdent:
			if forbidden[t.s] {
				return Result{}, deny(CodeForbiddenWord, "palabra no permitida en una consulta de solo lectura: %s", t.s)
			}
			if t.s == "for" && i+1 < len(toks) && toks[i+1].k == tIdent {
				switch toks[i+1].s {
				case "update", "share", "no", "key":
					return Result{}, deny(CodeForbiddenWord, "no se admiten bloqueos de filas (FOR UPDATE/SHARE)")
				}
			}
			next := i + 1
			if next < len(toks) && toks[next].k == tPunct && toks[next].s == "(" {
				prev := token{}
				if i > 0 {
					prev = toks[i-1]
				}
				if prev.k == tPunct && prev.s == "." {
					return Result{}, deny(CodeFunction, "no se admiten llamadas a funciones calificadas (esquema.función)")
				}
				switch {
				case structural[t.s], typeNames[t.s]:
				case prev.k == tIdent && prev.s == "as": // alias con lista de columnas: AS t(a, b)
				case allowedFuncs[t.s]:
				default:
					return Result{}, deny(CodeFunction, "función no autorizada: %s", trunc(t.s))
				}
			}
		case tQIdent:
			if i+1 < len(toks) && toks[i+1].k == tPunct && toks[i+1].s == "(" {
				prev := token{}
				if i > 0 {
					prev = toks[i-1]
				}
				if !(prev.k == tIdent && prev.s == "as") {
					return Result{}, deny(CodeFunction, "no se admiten llamadas a funciones con nombre entre comillas")
				}
			}
		}
	}
	for p := 1; p <= maxParam; p++ {
		if !seenParam[p] {
			return Result{}, deny(CodeParams, "los parámetros deben ser consecutivos desde $1 (falta $%d)", p)
		}
	}
	// La sentencia se devuelve tal cual (con su «;» final y comentarios, que PostgreSQL admite): no se
	// reescribe nada, para que lo que se ejecuta sea exactamente lo que se verificó.
	norm := strings.TrimSpace(sql)
	return Result{SQL: norm, ParamCount: maxParam}, nil
}

func trunc(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// IsViolation extrae la violación de un error.
func IsViolation(err error) (*Violation, bool) {
	var v *Violation
	if errors.As(err, &v) {
		return v, true
	}
	return nil, false
}
