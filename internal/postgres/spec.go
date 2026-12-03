package postgres

// FORMATO DE DML ESTRUCTURADO (F4) — INSERT, UPDATE y DELETE.
//
// El agente NO envía SQL: envía una especificación JSON limitada y validada. Este archivo contiene la parte PURA
// (sin base de datos): análisis estricto, validación, forma canónica y generación de SQL PARAMETRIZADO.
//
// Reglas de diseño:
//   - ningún valor se interpola en el SQL: todos viajan como parámetros ($1…$n) de texto, tipados por el servidor;
//   - los identificadores (esquema, tabla, columnas) solo pueden ser minúsculas simples ^[a-z_][a-z0-9_$]{0,62}$ y se
//     delimitan con comillas dobles; además se comprueba su existencia en el catálogo del motor;
//   - los predicados son estructurados (columna, operador de una lista cerrada, valor): no hay fragmentos SQL;
//   - UPDATE y DELETE exigen condiciones (al menos una de igualdad/IN/IS NULL), un número de filas esperado entre 1 y el
//     límite de la conexión, y una tabla con clave primaria (para fijar la instantánea que se revisa y se vuelve a
//     comprobar al ejecutar);
//   - INSERT debe incluir la clave primaria (para poder conciliar un resultado incierto con evidencia verificable);
//   - no hay DDL, TRUNCATE, MERGE, CALL, DO, funciones ni expresiones: solo valores y, en UPDATE, «columna = columna + 1»
//     sobre columnas enteras declaradas en «increment» (control de versión optimista).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	SpecVersion     = 1
	MaxSpecBytes    = 256 << 10
	MaxSetColumns   = 64
	MaxPredicates   = 8
	MaxInValues     = 100
	MaxValueBytes   = 64 << 10
	MaxChangeRows   = 100 // tope duro; la conexión puede reducirlo
	MaxExpiresInSec = 86400
)

// Operaciones DML admitidas.
const (
	OpInsert = "insert"
	OpUpdate = "update"
	OpDelete = "delete"
)

var identRe2 = regexp.MustCompile(`^[a-z_][a-z0-9_$]{0,62}$`)

// Pred es un predicado estructurado. Los predicados de una operación se combinan con AND.
type Pred struct {
	Col    string `json:"col"`
	Op     string `json:"op"` // eq, ne, lt, le, gt, ge, in, is_null, not_null
	Value  any    `json:"value,omitempty"`
	Values []any  `json:"values,omitempty"`
}

// Spec es la especificación de un cambio. Los valores son escalares JSON: cadena, número, booleano o null.
type Spec struct {
	Op           string           `json:"op"`
	Schema       string           `json:"schema"`
	Table        string           `json:"table"`
	Set          map[string]any   `json:"set,omitempty"`       // update
	Increment    []string         `json:"increment,omitempty"` // update: col = col + 1 (enteros)
	Rows         []map[string]any `json:"rows,omitempty"`      // insert
	Where        []Pred           `json:"where,omitempty"`     // update / delete
	ExpectedRows int              `json:"expected_rows"`
	// ExpiresInSeconds es solo una petición de vencimiento: NO forma parte del payload hasheado.
	ExpiresInSeconds int `json:"expires_in_seconds,omitempty"`
}

// SpecError describe un rechazo de la especificación (sin eco de valores del agente).
type SpecError struct{ Msg string }

func (e *SpecError) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &SpecError{Msg: fmt.Sprintf(f, a...)} }

// ParseSpec interpreta y valida la forma de una especificación. No consulta la base de datos.
func ParseSpec(raw []byte, maxRows int) (Spec, error) {
	var s Spec
	if len(raw) == 0 || len(raw) > MaxSpecBytes {
		return s, bad("la especificación debe tener entre 1 byte y %d", MaxSpecBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(&s); err != nil {
		return s, bad("JSON inválido o con campos desconocidos (op, schema, table, set, increment, rows, where, expected_rows, expires_in_seconds)")
	}
	if _, err := dec.Token(); err != io.EOF {
		return s, bad("datos tras la especificación")
	}
	if maxRows <= 0 || maxRows > MaxChangeRows {
		maxRows = MaxChangeRows
	}
	if !identRe2.MatchString(s.Schema) || !identRe2.MatchString(s.Table) {
		return s, bad("schema y table deben ser identificadores simples en minúsculas (^[a-z_][a-z0-9_$]{0,62}$)")
	}
	if strings.HasPrefix(s.Schema, "pg_") || s.Schema == "information_schema" {
		return s, bad("no se admiten esquemas del sistema")
	}
	if s.ExpiresInSeconds < 0 || s.ExpiresInSeconds > MaxExpiresInSec {
		return s, bad("expires_in_seconds fuera de rango (1-%d)", MaxExpiresInSec)
	}
	switch s.Op {
	case OpInsert:
		if len(s.Set) > 0 || len(s.Increment) > 0 || len(s.Where) > 0 {
			return s, bad("insert solo admite «rows»")
		}
		if len(s.Rows) == 0 || len(s.Rows) > maxRows {
			return s, bad("insert requiere de 1 a %d filas en «rows»", maxRows)
		}
		if s.ExpectedRows == 0 {
			s.ExpectedRows = len(s.Rows)
		}
		if s.ExpectedRows != len(s.Rows) {
			return s, bad("expected_rows debe coincidir con el número de filas insertadas (%d)", len(s.Rows))
		}
		var keys []string
		for i, row := range s.Rows {
			if len(row) == 0 || len(row) > MaxSetColumns {
				return s, bad("cada fila debe tener de 1 a %d columnas", MaxSetColumns)
			}
			k := sortedKeys(row)
			if i == 0 {
				keys = k
			} else if strings.Join(k, ",") != strings.Join(keys, ",") {
				return s, bad("todas las filas deben tener exactamente las mismas columnas")
			}
			for c, v := range row {
				if err := checkCol(c); err != nil {
					return s, err
				}
				if err := checkValue(v); err != nil {
					return s, err
				}
			}
		}
	case OpUpdate, OpDelete:
		if len(s.Rows) > 0 {
			return s, bad("«rows» solo es válido en insert")
		}
		if s.Op == OpDelete && (len(s.Set) > 0 || len(s.Increment) > 0) {
			return s, bad("delete no admite «set» ni «increment»")
		}
		if s.Op == OpUpdate {
			if len(s.Set)+len(s.Increment) == 0 || len(s.Set) > MaxSetColumns || len(s.Increment) > 8 {
				return s, bad("update requiere «set» y/o «increment» (máx. %d columnas)", MaxSetColumns)
			}
			for c, v := range s.Set {
				if err := checkCol(c); err != nil {
					return s, err
				}
				if err := checkValue(v); err != nil {
					return s, err
				}
			}
			seen := map[string]bool{}
			for _, c := range s.Increment {
				if err := checkCol(c); err != nil {
					return s, err
				}
				if seen[c] {
					return s, bad("columna repetida en «increment»")
				}
				if _, dup := s.Set[c]; dup {
					return s, bad("una columna no puede estar a la vez en «set» e «increment»")
				}
				seen[c] = true
			}
			sort.Strings(s.Increment)
		}
		if len(s.Where) == 0 || len(s.Where) > MaxPredicates {
			return s, bad("%s requiere de 1 a %d predicados en «where» (no se admite sin condiciones)", s.Op, MaxPredicates)
		}
		specific := false
		for _, p := range s.Where {
			if err := checkPred(p); err != nil {
				return s, err
			}
			if p.Op == "eq" || p.Op == "in" || p.Op == "is_null" {
				specific = true
			}
		}
		if !specific {
			return s, bad("«where» debe incluir al menos un predicado de igualdad (eq), IN o is_null: los rangos solos son demasiado amplios")
		}
		// 0 se admite (p. ej. un UPDATE de limpieza que en este entorno no afecta a ninguna fila), pero debe declararse
		// EXPLÍCITAMENTE: omitir expected_rows no equivale a «0 filas»
		var keys map[string]json.RawMessage
		if json.Unmarshal(raw, &keys) != nil {
			return s, bad("JSON inválido")
		}
		if _, ok := keys["expected_rows"]; !ok {
			return s, bad("update/delete exigen expected_rows (0 a %d)", maxRows)
		}
		if s.ExpectedRows < 0 || s.ExpectedRows > maxRows {
			return s, bad("expected_rows debe estar entre 0 y %d", maxRows)
		}
	default:
		return s, bad("op debe ser insert, update o delete")
	}
	return s, nil
}

func sortedKeys(m map[string]any) []string {
	k := make([]string, 0, len(m))
	for c := range m {
		k = append(k, c)
	}
	sort.Strings(k)
	return k
}

func checkCol(c string) error {
	if !identRe2.MatchString(c) {
		return bad("columna con nombre no válido (identificadores simples en minúsculas)")
	}
	return nil
}

// checkValue admite solo escalares JSON: cadena, número, booleano o null.
func checkValue(v any) error {
	switch x := v.(type) {
	case nil, bool, json.Number:
		return nil
	case string:
		if len(x) > MaxValueBytes || !utf8.ValidString(x) || strings.ContainsRune(x, 0) {
			return bad("valor de texto no válido (UTF-8, sin NUL, ≤ %d bytes)", MaxValueBytes)
		}
		return nil
	}
	return bad("los valores deben ser escalares JSON (cadena, número, booleano o null); para json/arreglos use una cadena con su texto")
}

func checkPred(p Pred) error {
	if err := checkCol(p.Col); err != nil {
		return err
	}
	switch p.Op {
	case "eq", "ne", "lt", "le", "gt", "ge":
		if p.Value == nil || len(p.Values) > 0 {
			return bad("el predicado %s requiere «value» (no nulo); use is_null/not_null para NULL", p.Op)
		}
		return checkValue(p.Value)
	case "in":
		if p.Value != nil || len(p.Values) == 0 || len(p.Values) > MaxInValues {
			return bad("el predicado in requiere «values» de 1 a %d elementos", MaxInValues)
		}
		for _, v := range p.Values {
			if v == nil {
				return bad("in no admite NULL")
			}
			if err := checkValue(v); err != nil {
				return err
			}
		}
		return nil
	case "is_null", "not_null":
		if p.Value != nil || len(p.Values) > 0 {
			return bad("el predicado %s no admite valores", p.Op)
		}
		return nil
	}
	return bad("operador de predicado no válido (eq, ne, lt, le, gt, ge, in, is_null, not_null)")
}

// ---------- metadatos del destino (resueltos en la base) ----------

// ColMeta describe una columna del catálogo del motor.
type ColMeta struct {
	Num        int    `json:"num"`
	Name       string `json:"name"`
	Type       string `json:"type"` // format_type
	NotNull    bool   `json:"not_null"`
	HasDefault bool   `json:"has_default"`
	Generated  bool   `json:"generated"`
	Identity   string `json:"identity"` // "", "a" (always) o "d" (by default)
	Integer    bool   `json:"integer"`
}

// TableMeta es la resolución segura del destino.
type TableMeta struct {
	Relid       uint32    `json:"relid"`
	Kind        string    `json:"kind"` // r | p
	Cols        []ColMeta `json:"cols"`
	PK          []string  `json:"pk"`
	Triggers    []string  `json:"triggers"`
	HasRules    bool      `json:"has_rules"`
	RLS         bool      `json:"rls"`
	Fingerprint string    `json:"fingerprint"`
}

func (m TableMeta) col(n string) (ColMeta, bool) {
	for _, c := range m.Cols {
		if c.Name == n {
			return c, true
		}
	}
	return ColMeta{}, false
}

func (m TableMeta) isPK(n string) bool {
	for _, c := range m.PK {
		if c == n {
			return true
		}
	}
	return false
}

// CheckAgainst valida la especificación contra los metadatos reales (existencia, tipos, claves).
func (s Spec) CheckAgainst(m TableMeta) error {
	if m.Kind != "r" && m.Kind != "p" {
		return bad("el destino debe ser una tabla ordinaria o particionada (no vistas, vistas materializadas ni tablas foráneas)")
	}
	if m.HasRules {
		return bad("la tabla tiene reglas (rules) de reescritura: no se admiten escrituras estructuradas sobre ella")
	}
	if len(m.PK) == 0 {
		return bad("la tabla no tiene clave primaria: es necesaria para fijar y comprobar las filas afectadas")
	}
	need := func(c string) (ColMeta, error) {
		cm, ok := m.col(c)
		if !ok {
			return cm, bad("la columna «%s» no existe en la tabla", c)
		}
		return cm, nil
	}
	writable := func(c string) error {
		cm, err := need(c)
		if err != nil {
			return err
		}
		if cm.Generated || cm.Identity == "a" {
			return bad("la columna «%s» es generada o de identidad GENERATED ALWAYS: no se puede escribir", c)
		}
		return nil
	}
	switch s.Op {
	case OpInsert:
		for c := range s.Rows[0] {
			if err := writable(c); err != nil {
				return err
			}
		}
		for _, pk := range m.PK {
			if _, ok := s.Rows[0][pk]; !ok {
				return bad("insert debe incluir los valores de la clave primaria («%s»): permiten verificar el resultado si queda incierto", pk)
			}
			for _, r := range s.Rows {
				if r[pk] == nil {
					return bad("la clave primaria no puede ser NULL")
				}
			}
		}
	case OpUpdate:
		for c := range s.Set {
			if err := writable(c); err != nil {
				return err
			}
			if m.isPK(c) {
				return bad("no se modifican columnas de la clave primaria («%s»)", c)
			}
		}
		for _, c := range s.Increment {
			if err := writable(c); err != nil {
				return err
			}
			cm, _ := m.col(c)
			if !cm.Integer || m.isPK(c) {
				return bad("increment solo admite columnas enteras que no sean clave primaria («%s»)", c)
			}
		}
	}
	for _, p := range s.Where {
		if _, err := need(p.Col); err != nil {
			return err
		}
	}
	return nil
}

// ---------- generación de SQL parametrizado ----------

func q(id string) string { return `"` + id + `"` }

// valueText convierte un escalar JSON en el texto del parámetro (nil = NULL). Sin conversiones de tipo del cliente:
// el servidor interpreta el texto según el tipo de la columna.
func valueText(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case bool:
		if x {
			return "true"
		}
		return "false"
	case json.Number:
		return x.String()
	case string:
		return x
	}
	return nil
}

type builder struct {
	args []any
}

func (b *builder) param(v any) string {
	b.args = append(b.args, valueText(v))
	return fmt.Sprintf("$%d", len(b.args))
}

func (b *builder) preds(ps []Pred) string {
	parts := make([]string, 0, len(ps))
	for _, p := range ps {
		c := q(p.Col)
		switch p.Op {
		case "eq":
			parts = append(parts, c+" = "+b.param(p.Value))
		case "ne":
			parts = append(parts, c+" <> "+b.param(p.Value))
		case "lt":
			parts = append(parts, c+" < "+b.param(p.Value))
		case "le":
			parts = append(parts, c+" <= "+b.param(p.Value))
		case "gt":
			parts = append(parts, c+" > "+b.param(p.Value))
		case "ge":
			parts = append(parts, c+" >= "+b.param(p.Value))
		case "in":
			ph := make([]string, len(p.Values))
			for i, v := range p.Values {
				ph[i] = b.param(v)
			}
			parts = append(parts, c+" IN ("+strings.Join(ph, ", ")+")")
		case "is_null":
			parts = append(parts, c+" IS NULL")
		case "not_null":
			parts = append(parts, c+" IS NOT NULL")
		}
	}
	return strings.Join(parts, " AND ")
}

// BuildDML genera la sentencia parametrizada (una sola) y sus argumentos. Determinista: mismas entradas, mismo SQL.
func (s Spec) BuildDML() (string, []any, error) {
	b := &builder{}
	tbl := q(s.Schema) + "." + q(s.Table)
	switch s.Op {
	case OpInsert:
		cols := sortedKeys(s.Rows[0])
		qc := make([]string, len(cols))
		for i, c := range cols {
			qc[i] = q(c)
		}
		rows := make([]string, len(s.Rows))
		for i, r := range s.Rows {
			ph := make([]string, len(cols))
			for j, c := range cols {
				ph[j] = b.param(r[c])
			}
			rows[i] = "(" + strings.Join(ph, ", ") + ")"
		}
		return "INSERT INTO " + tbl + " (" + strings.Join(qc, ", ") + ") VALUES " + strings.Join(rows, ", "), b.args, nil
	case OpUpdate:
		var sets []string
		for _, c := range sortedKeys(s.Set) {
			sets = append(sets, q(c)+" = "+b.param(s.Set[c]))
		}
		for _, c := range s.Increment {
			sets = append(sets, q(c)+" = "+q(c)+" + 1")
		}
		return "UPDATE " + tbl + " SET " + strings.Join(sets, ", ") + " WHERE " + b.preds(s.Where), b.args, nil
	case OpDelete:
		return "DELETE FROM " + tbl + " WHERE " + b.preds(s.Where), b.args, nil
	}
	return "", nil, errors.New("operación no soportada")
}

func orderBy(alias string, pk []string) string {
	o := make([]string, len(pk))
	for i, c := range pk {
		if alias == "" {
			o[i] = q(c)
		} else {
			o[i] = alias + "." + q(c)
		}
	}
	return strings.Join(o, ", ")
}

// SnapshotSQL devuelve la consulta que fija la instantánea de las filas afectadas: número de filas y MD5 del texto de las
// filas ordenadas por clave primaria. lock=true añade FOR UPDATE (solo dentro de la transacción de escritura).
func (s Spec) SnapshotSQL(pk []string, lock bool) (string, []any) {
	b := &builder{}
	tbl := q(s.Schema) + "." + q(s.Table)
	where := b.preds(s.Where)
	ord := orderBy("l", pk)
	inner := "SELECT * FROM " + tbl + " WHERE " + where + " ORDER BY " + orderBy("", pk)
	if lock {
		inner += " FOR UPDATE"
	}
	return "WITH l AS (" + inner + ") SELECT count(*)::text, md5(coalesce(string_agg(l::text, E'\\n' ORDER BY " + ord + "), '')) FROM l", b.args
}

// PKListSQL devuelve las claves primarias (como texto) de las filas que cumplen el predicado, hasta limit+1, seguidas de
// los valores actuales de las columnas de «increment» (si las hay).
func (s Spec) PKListSQL(pk []string, limit int) (string, []any) {
	b := &builder{}
	cols := make([]string, 0, len(pk)+len(s.Increment))
	for _, c := range pk {
		cols = append(cols, q(c)+"::text")
	}
	for _, c := range s.Increment {
		cols = append(cols, q(c)+"::text")
	}
	return "SELECT " + strings.Join(cols, ", ") + " FROM " + q(s.Schema) + "." + q(s.Table) + " WHERE " + b.preds(s.Where) +
		" ORDER BY " + orderBy("", pk) + fmt.Sprintf(" LIMIT %d", limit+1), b.args
}

// ---------- payload canónico ----------

// Snapshot fija el estado revisado de las filas afectadas.
type Snapshot struct {
	Count  int        `json:"count"`
	SHA256 string     `json:"md5"` // huella del texto de las filas (md5 del motor)
	PKs    [][]string `json:"pks"`
	// Before: valores ANTERIORES de las columnas de «increment» (alineados con PKs), para poder verificar «col = col + 1».
	Before [][]string `json:"before,omitempty"`
}

// Payload es lo que se almacena, se hashea y se aprueba. Contiene TODO lo necesario para ejecutar y verificar.
type Payload struct {
	V        int       `json:"v"`
	Spec     Spec      `json:"spec"`
	Target   TableMeta `json:"target"`
	Snapshot *Snapshot `json:"snapshot,omitempty"`
	Limits   PLimits   `json:"limits"`
	Dest     Dest      `json:"destination"`
}

type PLimits struct {
	MaxRowsChanged     int `json:"max_rows_changed"`
	StatementTimeoutMs int `json:"statement_timeout_ms"`
	LockTimeoutMs      int `json:"lock_timeout_ms"`
}

// Dest identifica el destino verificado al preparar.
type Dest struct {
	Database         string `json:"database"`
	SystemIdentifier string `json:"system_identifier,omitempty"`
}

// Canonical devuelve la forma canónica (JSON determinista) del payload.
func (p Payload) Canonical() []byte {
	p.Spec.ExpiresInSeconds = 0
	b, _ := json.Marshal(p)
	return b
}

// ParsePayload reconstruye un payload almacenado (estricto).
func ParsePayload(b []byte) (Payload, error) {
	var p Payload
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(&p); err != nil || p.V != SpecVersion {
		return p, errors.New("payload ilegible")
	}
	return p, nil
}

// ---------- resumen para humanos (aprobador) ----------

var sensitiveRe = regexp.MustCompile(`(?i)(pass|pwd|secret|token|api_?key|hash|clave|contrase|tarjeta|card|cvv|ssn|dni|iban|private)`)

// Sensitive informa si el nombre de una columna sugiere un dato sensible (su valor no se muestra).
func Sensitive(col string) bool { return sensitiveRe.MatchString(col) }

// Display muestra un valor de forma segura para el aprobador: acotado y, si la columna es sensible, oculto.
func Display(col string, v any) string {
	if Sensitive(col) {
		switch x := v.(type) {
		case nil:
			return "NULL"
		case string:
			return fmt.Sprintf("‹oculto: %d caracteres›", utf8.RuneCountInString(x))
		}
		return "‹oculto›"
	}
	switch x := v.(type) {
	case nil:
		return "NULL"
	case string:
		r := []rune(x)
		if len(r) > 60 {
			return fmt.Sprintf("%q…(%d caracteres)", string(r[:60]), len(r))
		}
		return fmt.Sprintf("%q", x)
	case json.Number:
		return x.String()
	case bool:
		return fmt.Sprintf("%v", x)
	}
	return "?"
}

// Review es la vista que revisa el aprobador: SQL parametrizado + valores resumidos.
type Review struct {
	Op           string   `json:"op"`
	Table        string   `json:"table"`
	SQL          string   `json:"sql"`
	Columns      []string `json:"columns"`
	Values       []string `json:"values"`    // «columna = valor» (acotados/ocultos)
	Predicate    []string `json:"predicate"` // legible
	ExpectedRows int      `json:"expectedRows"`
	SnapshotRows int      `json:"snapshotRows"`
	SamplePKs    []string `json:"samplePks"`
	PK           []string `json:"pk"`
	Triggers     []string `json:"triggers"`
	RLS          bool     `json:"rowLevelSecurity"`
	Warnings     []string `json:"warnings"`
}

// Review construye la vista de revisión a partir del payload (determinista).
func (p Payload) Review() (Review, error) {
	sql, _, err := p.Spec.BuildDML()
	if err != nil {
		return Review{}, err
	}
	r := Review{Op: p.Spec.Op, Table: p.Spec.Schema + "." + p.Spec.Table, SQL: sql, ExpectedRows: p.Spec.ExpectedRows, PK: p.Target.PK,
		Triggers: append([]string{}, p.Target.Triggers...), RLS: p.Target.RLS, Warnings: []string{}}
	switch p.Spec.Op {
	case OpInsert:
		r.Columns = sortedKeys(p.Spec.Rows[0])
		for i, row := range p.Spec.Rows {
			for _, c := range r.Columns {
				r.Values = append(r.Values, fmt.Sprintf("fila %d: %s = %s", i+1, c, Display(c, row[c])))
			}
		}
	case OpUpdate:
		for _, c := range sortedKeys(p.Spec.Set) {
			r.Columns = append(r.Columns, c)
			r.Values = append(r.Values, c+" = "+Display(c, p.Spec.Set[c]))
		}
		for _, c := range p.Spec.Increment {
			r.Columns = append(r.Columns, c)
			r.Values = append(r.Values, c+" = "+c+" + 1")
		}
	}
	for _, pr := range p.Spec.Where {
		switch pr.Op {
		case "in":
			vs := make([]string, len(pr.Values))
			for i, v := range pr.Values {
				vs[i] = Display(pr.Col, v)
			}
			r.Predicate = append(r.Predicate, pr.Col+" IN ("+strings.Join(vs, ", ")+")")
		case "is_null":
			r.Predicate = append(r.Predicate, pr.Col+" IS NULL")
		case "not_null":
			r.Predicate = append(r.Predicate, pr.Col+" IS NOT NULL")
		default:
			ops := map[string]string{"eq": "=", "ne": "<>", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}
			r.Predicate = append(r.Predicate, pr.Col+" "+ops[pr.Op]+" "+Display(pr.Col, pr.Value))
		}
	}
	if p.Snapshot != nil {
		r.SnapshotRows = p.Snapshot.Count
		for i, pk := range p.Snapshot.PKs {
			if i >= 10 {
				break
			}
			r.SamplePKs = append(r.SamplePKs, strings.Join(pk, "/"))
		}
	}
	if len(p.Target.Triggers) > 0 {
		r.Warnings = append(r.Warnings, "la tabla tiene triggers: se ejecutarán dentro de la transacción y pueden tener efectos que un ROLLBACK no deshace (secuencias, notificaciones, llamadas externas)")
	}
	if p.Target.RLS {
		r.Warnings = append(r.Warnings, "la tabla tiene seguridad por filas (RLS): las filas afectadas dependen de las políticas del rol de escritura")
	}
	return r, nil
}
