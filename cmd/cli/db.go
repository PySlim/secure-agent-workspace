package main

// Subárbol «db» de la CLI del agente (F3): LECTURA de bases de datos PostgreSQL y Oracle (y escrituras estructuradas preparadas solo en PostgreSQL) mediante Secure Executor.
// La CLI nunca recibe contraseñas ni datos de conexión: solo envía el alias, la consulta y sus parámetros
// por el socket del agente. Los resultados llegan acotados por el servidor.

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"example.com/secure-executor/internal/config"
)

const maxQueryFile = 64 << 10

func dbUsage() {
	fmt.Fprintln(os.Stderr, `Uso: secure-exec db … (PostgreSQL y Oracle; salida compacta, --json = JSON del servidor)

  secure-exec db connections list
  secure-exec db test --connection ALIAS
  secure-exec db schema list --connection ALIAS
  secure-exec db table list --connection ALIAS [--schema ESQUEMA]
  secure-exec db column list --connection ALIAS --table ESQUEMA.TABLA
  secure-exec db query --connection ALIAS --file CONSULTA.sql [--arg VALOR]... [--max-rows N] [--output RESULTADO.json]
  secure-exec db change prepare --connection ALIAS --file CAMBIO.json     (PREPARA una escritura estructurada; ver «escritura=» en connections list)
  secure-exec db change list
  secure-exec db change status OPID
  secure-exec db change cancel OPID
  secure-exec db migration prepare --connection ALIAS --file MIGRACION.sql [--name NOMBRE]   (script SQL con DDL en UNA transacción;
       ver «migraciones=» en connections list; estado con «db change status OPID»)

La conexión se elige SIEMPRE con --connection (no hay conexión predeterminada). La consulta va en un archivo: UNA sola
sentencia SELECT/WITH/VALUES/TABLE (PostgreSQL) o SELECT/WITH (Oracle) con parámetros $1, $2… (PostgreSQL) o :1, :2… (Oracle) cuyos valores se pasan con --arg (en orden; «--arg @null» = NULL).
Oracle es SOLO LECTURA: no existen escrituras Oracle (db change se rechaza para conexiones Oracle).
No incluya contraseñas ni claves en consultas ni argumentos: esta CLI nunca las necesita. «db change prepare» PREPARA una operación estructurada
(INSERT/UPDATE/DELETE en JSON, sin SQL libre, sin DDL). Según la conexión («db connections list»): escritura=con-aprobación → queda PENDIENTE hasta que
un operador humano la apruebe por otro canal; escritura=automática → se EJECUTA al prepararla y la respuesta ya trae el estado final. Producción: nunca.
Una operación preparada NO está ejecutada hasta que «db change status» muestre estado=executed. Si el estado es indeterminate: no reintente. Los resultados están limitados en filas, bytes y tiempo; los valores se muestran como texto
tal cual los devuelve el motor (PostgreSQL: bool t/f, bytea \x…; Oracle: NUMBER exacto, fechas ISO-8601, RAW/BLOB en hexadecimal; NULL se muestra como <NULL>).`)
	os.Exit(2)
}

func dbUsageMsg(msg string) {
	fmt.Fprintln(os.Stderr, "Error:", msg)
	dbUsage()
}

func requireConnection(alias string) string {
	if alias == "" {
		dbUsageMsg("falta --connection ALIAS (consulte las conexiones con: secure-exec db connections list)")
	}
	if err := config.ValidateAlias(alias); err != nil {
		dbUsageMsg(err.Error())
	}
	return alias
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func dbMain() {
	a := os.Args[2:]
	if len(a) == 0 {
		dbUsage()
	}
	switch {
	case len(a) == 2 && a[0] == "connections" && a[1] == "list":
		b, e := listConnections()
		if e != nil {
			fatal(e)
		}
		if jsonOut {
			fmt.Println(string(b))
			return
		}
		printConnections(b)
	case a[0] == "test":
		fs := flag.NewFlagSet("test", flag.ExitOnError)
		conn := fs.String("connection", "", "")
		_ = fs.Parse(a[1:])
		alias := requireConnection(*conn)
		b, e := api("POST", "/v1/connections/"+alias+"/test", nil)
		if e != nil {
			fatal(e)
		}
		if jsonOut {
			fmt.Println(string(b))
			return
		}
		printDBTest(b)
	case len(a) >= 2 && a[0] == "schema" && a[1] == "list":
		fs := flag.NewFlagSet("schema", flag.ExitOnError)
		conn := fs.String("connection", "", "")
		_ = fs.Parse(a[2:])
		printResult(dbGet("/v1/connections/" + requireConnection(*conn) + "/schemas"))
	case len(a) >= 2 && a[0] == "table" && a[1] == "list":
		fs := flag.NewFlagSet("table", flag.ExitOnError)
		conn := fs.String("connection", "", "")
		schema := fs.String("schema", "", "")
		_ = fs.Parse(a[2:])
		p := "/v1/connections/" + requireConnection(*conn) + "/tables"
		if *schema != "" {
			p += "?schema=" + url.QueryEscape(*schema)
		}
		printResult(dbGet(p))
	case len(a) >= 2 && a[0] == "column" && a[1] == "list":
		fs := flag.NewFlagSet("column", flag.ExitOnError)
		conn := fs.String("connection", "", "")
		table := fs.String("table", "", "")
		_ = fs.Parse(a[2:])
		if *table == "" {
			dbUsageMsg("falta --table ESQUEMA.TABLA")
		}
		printResult(dbGet("/v1/connections/" + requireConnection(*conn) + "/columns?table=" + url.QueryEscape(*table)))
	case a[0] == "query":
		dbQuery(a[1:])
	case a[0] == "change":
		dbChange(a[1:])
	case a[0] == "migration":
		dbMigration(a[1:])
	default:
		dbUsage()
	}
}

func dbGet(path string) []byte {
	b, e := api("GET", path, nil)
	if e != nil {
		fatal(e)
	}
	return b
}

func dbQuery(a []string) {
	fs := flag.NewFlagSet("query", flag.ExitOnError)
	conn := fs.String("connection", "", "")
	file := fs.String("file", "", "")
	maxRows := fs.Int("max-rows", 0, "")
	output := fs.String("output", "", "")
	var args multiFlag
	fs.Var(&args, "arg", "")
	_ = fs.Parse(a)
	alias := requireConnection(*conn)
	if *file == "" {
		dbUsageMsg("falta --file CONSULTA.sql")
	}
	if *maxRows < 0 {
		dbUsageMsg("--max-rows debe ser ≥ 1")
	}
	sql, err := readQueryFile(*file)
	if err != nil {
		fatal(err)
	}
	body := map[string]any{"sql": sql}
	if len(args) > 0 {
		vals := make([]*string, len(args))
		for i := range args {
			if args[i] != "@null" {
				v := args[i]
				vals[i] = &v
			}
		}
		body["args"] = vals
	}
	if *maxRows > 0 {
		body["maxRows"] = *maxRows
	}
	b, e := api("POST", "/v1/connections/"+alias+"/query", body)
	if e != nil {
		fatal(e)
	}
	if *output != "" {
		if err := writeExclusive(*output, b); err != nil {
			fatal(fmt.Errorf("no se pudo guardar el resultado: %w", err))
		}
		var s struct {
			RowCount  int  `json:"rowCount"`
			Truncated bool `json:"truncated"`
		}
		_ = json.Unmarshal(b, &s)
		fmt.Printf("resultado guardado en %s (%d filas, truncado=%v, %d bytes)\n", *output, s.RowCount, s.Truncated, len(b))
		return
	}
	if jsonOut {
		fmt.Println(string(b))
		return
	}
	printResult(b)
}

// readQueryFile lee la consulta de un archivo regular y acotado (nunca de argumentos: así no queda en el historial del shell).
func readQueryFile(path string) (string, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return "", e
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("el archivo de consulta debe ser regular")
	}
	if info.Size() > maxQueryFile {
		return "", fmt.Errorf("la consulta supera %d bytes", maxQueryFile)
	}
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, maxQueryFile+1))
	if e != nil {
		return "", e
	}
	if strings.TrimSpace(string(b)) == "" {
		return "", errors.New("la consulta está vacía")
	}
	return string(b), nil
}

// ---------- salidas compactas ----------

type dbResult struct {
	Columns []struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"columns"`
	Rows        [][]*string `json:"rows"`
	RowCount    int         `json:"rowCount"`
	Truncated   bool        `json:"truncated"`
	TruncatedBy string      `json:"truncatedBy"`
	Redacted    bool        `json:"redacted"`
	ElapsedMs   int64       `json:"elapsedMs"`
	Limits      struct {
		MaxRows, MaxBytes, StatementTimeoutMs int
	} `json:"limits"`
}

func printResult(b []byte) {
	if jsonOut {
		fmt.Println(string(b))
		return
	}
	var r dbResult
	if json.Unmarshal(b, &r) != nil {
		fmt.Println(string(b))
		return
	}
	hdr := make([]string, len(r.Columns))
	for i, c := range r.Columns {
		hdr[i] = clean(c.Name, 60) + ":" + clean(c.Type, 30)
	}
	fmt.Println(strings.Join(hdr, " | "))
	for _, row := range r.Rows {
		cells := make([]string, len(row))
		for i, c := range row {
			if c == nil {
				cells[i] = "<NULL>"
			} else {
				cells[i] = clean(*c, 200)
			}
		}
		fmt.Println(strings.Join(cells, " | "))
	}
	extra := ""
	if r.Truncated {
		extra = fmt.Sprintf(" TRUNCADO por %s (máx. %d filas, %d bytes)", r.TruncatedBy, r.Limits.MaxRows, r.Limits.MaxBytes)
	}
	if r.Redacted {
		extra += " [algún valor fue ocultado por contener una credencial]"
	}
	fmt.Printf("filas=%d%s %dms\n", r.RowCount, extra, r.ElapsedMs)
}

// listConnections asks for the agent's connections. An executor without any connection configured has no
// connection routes (404): for the agent that means no connections, not a server error.
func listConnections() ([]byte, error) {
	b, e := api("GET", "/v1/connections", nil)
	if e != nil && strings.HasPrefix(e.Error(), "servidor HTTP 404:") {
		return []byte(`{"count":0,"connections":[]}`), nil
	}
	return b, e
}

func printConnections(b []byte) {
	var r struct {
		Connections []struct {
			Alias, Engine, Project, Environment, Status, Mode, Writes, Migrations string
			Enabled                                                               bool
			Operations, Schemas                                                   []string
			AWS                                                                   *struct {
				Region, Account string
				AllowedWrites   []string
			}
			Mail *struct{ Folders []string }
		} `json:"connections"`
	}
	if json.Unmarshal(b, &r) != nil {
		fmt.Println(string(b))
		return
	}
	if len(r.Connections) == 0 {
		fmt.Println("0 conexiones autorizadas para esta identidad")
		return
	}
	fmt.Printf("%d conexiones autorizadas (use --connection ALIAS)\n", len(r.Connections))
	for _, c := range r.Connections {
		st := c.Status
		if !c.Enabled {
			st = "deshabilitada"
		}
		w := ""
		switch c.Writes {
		case "approval":
			w = "  escritura=con-aprobación"
		case "auto":
			w = "  escritura=automática"
		}
		switch c.Migrations {
		case "approval":
			w += "  migraciones=con-aprobación"
		case "auto":
			w += "  migraciones=automáticas"
		}
		if c.AWS != nil {
			w += "  región=" + clean(c.AWS.Region, 20)
			if len(c.AWS.AllowedWrites) > 0 {
				w += "  escrituras=" + clean(strings.Join(c.AWS.AllowedWrites, ","), 300)
			}
		}
		if c.Mail != nil {
			w += "  carpetas=" + clean(strings.Join(c.Mail.Folders, ", "), 300)
		}
		fmt.Printf("%s  %s  %s/%s  %s  %s  ops=%s%s\n", clean(c.Alias, 32), clean(c.Engine, 12), clean(c.Project, 32), clean(c.Environment, 10), clean(st, 24), clean(c.Mode, 8), clean(strings.Join(c.Operations, ","), 120), w)
	}
}

func printDBTest(b []byte) {
	var r struct {
		OK            bool     `json:"ok"`
		ServerVersion string   `json:"serverVersion"`
		TLS           string   `json:"tls"`
		TargetCheck   string   `json:"targetCheck"`
		ReadOnlyRole  bool     `json:"readOnlyRole"`
		Warnings      []string `json:"warnings"`
		ElapsedMs     int64    `json:"elapsedMs"`
		Identity      *struct {
			Service, PDB, Instance string
		} `json:"identity"` // solo Oracle
	}
	if json.Unmarshal(b, &r) != nil {
		fmt.Println(string(b))
		return
	}
	engine := "PostgreSQL"
	id := ""
	if r.Identity != nil {
		engine = "Oracle"
		id = fmt.Sprintf(" identidad=servicio:%s,pdb:%s,instancia:%s", clean(r.Identity.Service, 16), clean(r.Identity.PDB, 16), clean(r.Identity.Instance, 16))
	}
	fmt.Printf("ok=%v servidor=%s %s tls=%s destino=%s%s rolSoloLectura=%v %dms\n", r.OK, engine, clean(r.ServerVersion, 30), clean(r.TLS, 20), clean(r.TargetCheck, 40), id, r.ReadOnlyRole, r.ElapsedMs)
	for _, w := range r.Warnings {
		fmt.Println("AVISO:", clean(w, 200))
	}
}

// ---------- escrituras estructuradas (F4): solo PREPARAR y consultar ----------

const maxChangeFile = 256 << 10

func dbChange(a []string) {
	if len(a) == 0 {
		dbUsage()
	}
	switch a[0] {
	case "prepare":
		fs := flag.NewFlagSet("change prepare", flag.ExitOnError)
		conn := fs.String("connection", "", "")
		file := fs.String("file", "", "")
		_ = fs.Parse(a[1:])
		alias := requireConnection(*conn)
		if *file == "" {
			dbUsageMsg("falta --file CAMBIO.json")
		}
		raw, err := readChangeFile(*file)
		if err != nil {
			fatal(err)
		}
		b, e := api("POST", "/v1/connections/"+alias+"/changes", json.RawMessage(raw))
		if e != nil {
			fatal(e)
		}
		if jsonOut {
			fmt.Println(string(b))
			return
		}
		printChange(b, true)
	case "list":
		b, e := api("GET", "/v1/connection-operations", nil)
		if e != nil {
			fatal(e)
		}
		if jsonOut {
			fmt.Println(string(b))
			return
		}
		var l struct {
			Operations []json.RawMessage `json:"operations"`
		}
		_ = json.Unmarshal(b, &l)
		if len(l.Operations) == 0 {
			fmt.Println("sin operaciones de bases de datos")
		}
		for _, o := range l.Operations {
			printChange(o, false)
		}
	case "status", "cancel":
		if len(a) != 2 || !validOpID(a[1]) {
			dbUsageMsg("indique el OPID (32 caracteres hexadecimales)")
		}
		var b []byte
		var e error
		if a[0] == "status" {
			b, e = api("GET", "/v1/connection-operations/"+a[1], nil)
		} else {
			b, e = api("POST", "/v1/connection-operations/"+a[1]+"/cancel", map[string]string{})
		}
		if e != nil {
			fatal(e)
		}
		if jsonOut {
			fmt.Println(string(b))
			return
		}
		printChange(b, false)
	default:
		dbUsage()
	}
}

func validOpID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// readChangeFile lee la especificación estructurada (JSON) de un archivo regular y acotado.
func readChangeFile(path string) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("el archivo del cambio debe ser regular")
	}
	if info.Size() > maxChangeFile {
		return nil, fmt.Errorf("el cambio supera %d bytes", maxChangeFile)
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, maxChangeFile+1))
	if e != nil {
		return nil, e
	}
	if !json.Valid(b) {
		return nil, errors.New("el archivo del cambio no es JSON válido")
	}
	return b, nil
}

const maxMigrationFile = 256 << 10

var migNameBad = regexp.MustCompile(`[^a-z0-9._-]+`)

// migrationName deriva un nombre válido del archivo («23b_bitacora.sql» → «23b_bitacora»).
func migrationName(path string) string {
	n := strings.ToLower(strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
	n = strings.Trim(migNameBad.ReplaceAllString(n, "-"), "-._")
	if len(n) > 64 {
		n = n[:64]
	}
	if n == "" {
		n = "migracion"
	}
	return n
}

func dbMigration(a []string) {
	if len(a) == 0 || a[0] != "prepare" {
		dbUsageMsg("uso: secure-exec db migration prepare --connection ALIAS --file MIGRACION.sql [--name NOMBRE]")
	}
	fs := flag.NewFlagSet("migration prepare", flag.ExitOnError)
	conn := fs.String("connection", "", "")
	file := fs.String("file", "", "")
	name := fs.String("name", "", "")
	_ = fs.Parse(a[1:])
	alias := requireConnection(*conn)
	if *file == "" {
		dbUsageMsg("falta --file MIGRACION.sql")
	}
	info, err := os.Lstat(*file)
	if err != nil {
		fatal(err)
	}
	if !info.Mode().IsRegular() {
		fatal(errors.New("el archivo de la migración debe ser regular"))
	}
	if info.Size() > maxMigrationFile {
		fatal(fmt.Errorf("la migración supera %d KiB", maxMigrationFile>>10))
	}
	sql, err := os.ReadFile(*file)
	if err != nil {
		fatal(err)
	}
	if !utf8.Valid(sql) {
		fatal(errors.New("la migración debe estar en UTF-8"))
	}
	n := *name
	if n == "" {
		n = migrationName(*file)
	}
	b, e := api("POST", "/v1/connections/"+alias+"/migrations", map[string]string{"name": n, "sql": string(sql)})
	if e != nil {
		fatal(e)
	}
	if jsonOut {
		fmt.Println(string(b))
		return
	}
	printChange(b, true)
}

// printAWSOutput muestra la respuesta de una escritura de AWS (o el error de la CLI si falló).
func printAWSOutput(state, out, note string) {
	if out != "" {
		var buf bytes.Buffer
		if json.Indent(&buf, []byte(out), "", "  ") == nil {
			out = buf.String()
		}
		if state == "executed" {
			fmt.Println(out)
		} else {
			fmt.Fprintf(os.Stderr, "error de la AWS CLI: %s\n", clean(out, 2000))
		}
	}
	switch note {
	case "withheld":
		fmt.Fprintln(os.Stderr, "La respuesta de esta operación contiene un secreto (clave privada, token…) y no se devuelve. Si el usuario lo necesita, debe obtenerlo él en la consola de AWS.")
	case "truncated":
		fmt.Fprintln(os.Stderr, "La respuesta superó el tamaño máximo y no se devuelve: consulta el resultado con «secure-exec aws call» (describe-/get-/list-).")
	case "redacted":
		fmt.Fprintln(os.Stderr, "Se tacharon campos con nombre de secreto ([REDACTED]).")
	}
}

func printChange(b []byte, prepared bool) {
	var o struct {
		OpID      string `json:"opId"`
		State     string `json:"state"`
		Conn      string `json:"connection"`
		Resource  string `json:"resource"`
		Kind      string `json:"kind"`
		Hash      string `json:"payloadSHA256"`
		Expires   string `json:"expiresAt"`
		ErrorCode string `json:"errorCode"`
		Reconcile bool   `json:"reconcileRequired"`
		Auto      bool   `json:"autoApproved"`
		ReqApp    *bool  `json:"requiresApproval"`
		Message   string `json:"message"`
		Evidence  *struct {
			Rows   int64  `json:"rowsAffected"`
			Output string `json:"output"`
			Note   string `json:"outputNote"`
		} `json:"evidence"`
		Summary *struct {
			Columns  []string `json:"columns"`
			Rows     int      `json:"expectedRows"`
			Trg      []string `json:"triggers"`
			Name     string   `json:"name"`
			Stmts    int      `json:"statements"`
			Kinds    string   `json:"kinds"`
			Warnings []string `json:"warnings"`
			Command  string   `json:"command"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(b, &o); err != nil {
		fmt.Println(string(b))
		return
	}
	line := fmt.Sprintf("op=%s estado=%s conexión=%s %s %s", o.OpID, o.State, o.Conn, o.Kind, o.Resource)
	if o.Evidence != nil && o.State == "executed" && o.Kind != "aws_call" && o.Kind != "tf_apply" {
		line += fmt.Sprintf(" filas=%d", o.Evidence.Rows)
	}
	if o.ErrorCode != "" {
		line += " error=" + o.ErrorCode
	}
	if o.Auto {
		line += " aprobación=automática"
	}
	if o.Reconcile {
		line += " CONCILIACIÓN-REQUERIDA(no reintentar)"
	}
	fmt.Println(line)
	if o.Reconcile && len(o.OpID) >= 8 {
		fmt.Println(reconcileHint(o.OpID))
	}
	if o.Kind == "aws_call" && o.Evidence != nil {
		printAWSOutput(o.State, o.Evidence.Output, o.Evidence.Note)
	}
	if prepared && o.Kind == "migration" && o.Summary != nil {
		fmt.Fprintf(os.Stderr, "migración %s: %d sentencia(s): %s\n", clean(o.Summary.Name, 64), o.Summary.Stmts, clean(o.Summary.Kinds, 400))
		for _, w := range o.Summary.Warnings {
			fmt.Fprintf(os.Stderr, "Aviso: %s\n", clean(w, 200))
		}
	}
	if prepared && o.Kind == "aws_call" && o.Summary != nil {
		fmt.Fprintf(os.Stderr, "llamada: %s\n", clean(o.Summary.Command, 600))
	}
	if prepared && o.ReqApp != nil && !*o.ReqApp { // aprobación automática: el resultado ya es definitivo
		fmt.Fprintf(os.Stderr, "\n%s\n", clean(o.Message, 300))
		if o.State != "executed" {
			os.Exit(1)
		}
		return
	}
	if prepared {
		h := o.Hash
		if len(h) > 12 {
			h = h[:12]
		}
		ac := adminCmd()
		fmt.Fprintf(os.Stderr, "\nOperación %s PENDIENTE (hash %s…, expira %s). NO se ha escrito nada. Un operador debe revisarla y aprobarla:\n  %s db-operations show %s\n  %s db-operations approve %s\n", o.OpID, h, o.Expires, ac, o.OpID, ac, o.OpID)
		if o.Summary != nil && len(o.Summary.Trg) > 0 {
			fmt.Fprintf(os.Stderr, "Aviso: la tabla tiene triggers (%s); sus efectos los verá el aprobador.\n", strings.Join(o.Summary.Trg, ", "))
		}
	}
}

// reconcileHint is what the agent must tell the user about an operation whose result is unknown: not to retry it, and
// the exact command the user runs on their machine (the executor checks what happened and the user confirms).
func reconcileHint(opID string) string {
	return "RESULTADO DESCONOCIDO: no sé si se aplicó. NO la reintentes ni prepares otra igual. Dile al usuario, tal cual: " +
		"«La operación " + opID[:8] + " quedó con resultado desconocido. Ejecuta en tu equipo: ws reconcile " + opID[:8] +
		" (el ejecutor comprueba si se aplicó y tú lo confirmas). Avísame del resultado.»"
}
