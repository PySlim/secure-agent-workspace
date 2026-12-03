package oracle

// Pruebas contra Oracle AI Database 26ai Free (imagen COMPLETA) REAL, en el laboratorio local FICTICIO de
// experiments/f5d-oracle-lab. Se omiten si el laboratorio no está disponible.
//
// Variables: SECEX_ORA_TCPS_PORT (15221), SECEX_ORA_PORT (15220), SECEX_D_WORK (PKI y wallets; /tmp/x/f5d).
// Cada hallazgo se registra como «RESULT|prueba|VERIFICADO|HALLAZGO|detalle» para la evidencia.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/secrets"
)

const (
	sysPwd = "Lab-F5c-Ficticia1"
	wPwd   = "Wallet-Ficticia1"
	pPwd   = "P12-Ficticia1"
)

// contraseñas FICTICIAS de los usuarios del laboratorio
var userPw = map[string]string{
	"secex_rd": "Rd-Ficticia1", "secex_rd2": "Rd2-Ficticia1", "secex_rnp": "Rnp-Ficticia1", "secex_none": "None-Ficticia1",
	"secex_exec": "Exec-Ficticia1", "secex_rolepriv": "Rolepriv-Ficticia1", "secex_bad": "Bad-Ficticia1", "secex_rw": "Rw-Ficticia1",
	"secex_owner": "Owner-Ficticia1", "c##secex_rd": "Crd-Ficticia1",
}

func env(k string) string { return os.Getenv(k) }

func tport() int { p, _ := strconv.Atoi(env("SECEX_ORA_TCPS_PORT")); return p }
func port() int  { p, _ := strconv.Atoi(env("SECEX_ORA_PORT")); return p }
func work() string {
	if w := env("SECEX_D_WORK"); w != "" {
		return w
	}
	return "/tmp/x/f5d"
}

func need(t testing.TB) {
	t.Helper()
	if tport() == 0 || port() == 0 {
		t.Skip("laboratorio Oracle no disponible (SECEX_ORA_TCPS_PORT, SECEX_ORA_PORT)")
	}
}

// corpus reúne TODO lo que las pruebas vieron salir del conector (errores, resultados, registros): la prueba final
// TestZZSinFiltraciones lo examina en busca de contraseñas, claves y DSN.
var (
	corpusMu sync.Mutex
	corpus   []string
	startAt  = time.Now()
)

func addCorpus(s string) {
	corpusMu.Lock()
	corpus = append(corpus, s)
	corpusMu.Unlock()
}

func rec(t testing.TB, name, kind, detail string) {
	t.Helper()
	if !strings.HasPrefix(name, "motor_") && !strings.HasPrefix(name, "mutacion_") && !strings.HasPrefix(name, "control_") { // errores del controlador DIRECTO (sin el conector)
		addCorpus(detail)
	}
	for _, s := range []string{wPwd, pPwd, sysPwd, "PRIVATE KEY"} {
		if strings.Contains(detail, s) {
			kind, detail = "HALLAZGO", "EL REGISTRO CONTENÍA UN SECRETO (omitido)"
		}
	}
	for _, s := range userPw {
		if strings.Contains(detail, s) {
			kind, detail = "HALLAZGO", "EL REGISTRO CONTENÍA UN SECRETO (omitido)"
		}
	}
	t.Logf("RESULT|%s|%s|%s", name, kind, strings.Join(strings.Fields(detail), " "))
	// una expectativa NO cumplida es un FALLO de la prueba (así las mutaciones se detectan); «RIESGO_RESIDUAL» es solo informativo
	if kind == "HALLAZGO" {
		t.Errorf("EXPECTATIVA NO CUMPLIDA en %s: %s", name, strings.Join(strings.Fields(detail), " "))
	}
}

func verdict(ok bool) string {
	if ok {
		return "VERIFICADO"
	}
	return "HALLAZGO"
}

// ---------- escenarios de servidor (reinicia el listener dentro del contenedor) ----------

var swMu sync.Mutex
var curScenario = "good"

// useScenario activa un escenario de servidor (good|wronghost|otherca|expired) con extras opcionales («mtls», versión SSL).
func useScenario(t testing.TB, scenario string, extra ...string) {
	t.Helper()
	swMu.Lock()
	defer swMu.Unlock()
	key := scenario + "/" + strings.Join(extra, ",")
	if curScenario == key || curScenario == scenario && len(extra) == 0 {
		return
	}
	scenario0 := scenario
	_ = scenario0
	cmd := exec.Command("../../experiments/f5d-oracle-lab/lab.sh", append([]string{"tls", "use", scenario}, extra...)...)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "completed successfully") {
		curScenario = ""
		t.Fatalf("no se pudo activar el escenario %s: %v %s", scenario, err, out)
	}
	curScenario = scenario
	if len(extra) > 0 {
		curScenario = key
	}
	time.Sleep(1500 * time.Millisecond)
}

// ---------- catálogo y credenciales ----------

type env2 struct {
	t       testing.TB
	dir     string // directorio de credenciales (0700, ficticio)
	red     *secrets.Redactor
	logs    *logBuf
	nextSeq int
}

type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) Printf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, f+"\n", a...)
}
func (l *logBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func newEnv(t testing.TB) *env2 {
	t.Helper()
	d, err := os.MkdirTemp("", "secex-ora-cred-")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(d, 0o700)
	e := &env2{t: t, dir: d, red: secrets.Default(), logs: &logBuf{}}
	t.Cleanup(func() { addCorpus(e.logs.String()); os.RemoveAll(d) })
	return e
}

func (e *env2) put(name string, data []byte) {
	if err := os.WriteFile(filepath.Join(e.dir, name), data, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env2) copyPKI(dst, src string) {
	b, err := os.ReadFile(filepath.Join(work(), "pki", src))
	if err != nil {
		e.t.Fatal(err)
	}
	e.put(dst, b)
}

// connSpec describe una conexión de prueba.
type connSpec struct {
	Alias, User string
	Service     string // por defecto FREEPDB1
	SID         string
	Host        string // por defecto 127.0.0.1
	Port        int
	Plain       bool // tls.mode=disable (bucle local, dev)
	TLS         map[string]any
	Pin         map[string]any
	Schemas     []string
	Limits      map[string]any
	Env         string
}

func (e *env2) catalog(specs ...connSpec) (*connections.Catalog, *connections.Store) {
	e.t.Helper()
	var conns []map[string]any
	for i, s := range specs {
		secret := "pw-" + s.Alias
		e.put(secret, []byte(userPw[s.User]))
		c := map[string]any{"id": "ora-" + s.Alias, "alias": s.Alias, "engine": "oracle", "project": "lab", "environment": firstNonEmpty(s.Env, "dev"), "enabled": true,
			"host": firstNonEmpty(s.Host, "127.0.0.1"), "port": s.Port, "credentials": map[string]any{"read": map[string]any{"user": s.User, "secret": secret}}}
		if s.Port == 0 {
			c["port"] = tport()
			if s.Plain {
				c["port"] = port()
			}
		}
		if s.SID != "" {
			c["sid"] = s.SID
		} else {
			c["service_name"] = firstNonEmpty(s.Service, "FREEPDB1")
		}
		tl := map[string]any{}
		for k, v := range s.TLS {
			tl[k] = v
		}
		if s.Plain {
			tl["mode"] = "disable"
		}
		if len(tl) > 0 {
			c["tls"] = tl
		}
		if s.Pin != nil {
			c["identity_pin"] = s.Pin
		}
		if s.Schemas != nil {
			c["schemas"] = s.Schemas
		}
		if s.Limits != nil {
			c["limits"] = s.Limits
		}
		_ = i
		conns = append(conns, c)
	}
	b, _ := json.Marshal(map[string]any{"version": 1, "connections": conns})
	cat, err := connections.Parse(b)
	if err != nil {
		e.t.Fatalf("catálogo de prueba inválido: %v", err)
	}
	return cat, connections.NewStore(e.dir, e.red)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// conn devuelve un conector y un lector de lecturas sobre el alias.
type handle struct {
	c    *Connector
	cat  *connections.Catalog
	e    *env2
	conn connections.Connection
}

func (e *env2) open(spec connSpec) *handle {
	e.t.Helper()
	cat, st := e.catalog(spec)
	c := New(Options{Catalog: cat, Store: st, Red: e.red, Logf: e.logs.Printf})
	cn, _ := cat.ByAlias(spec.Alias)
	return &handle{c: c, cat: cat, e: e, conn: cn}
}

func (h *handle) key() connector.Secret {
	return func() (string, error) {
		s, err := h.c.st.Load(h.conn, connections.RoleRead)
		if err != nil {
			return "", err
		}
		defer s.Zero()
		return string(s.Bytes()), nil
	}
}

func (h *handle) read(op connector.Op, params map[string]string) (any, *connector.Failure) {
	return h.readCtx(context.Background(), op, params)
}

func (h *handle) readCtx(ctx context.Context, op connector.Op, params map[string]string) (any, *connector.Failure) {
	res, f := h.c.Read(ctx, connector.Target{ID: h.conn.ID, Alias: h.conn.Alias}, h.key(), connector.ReadRequest{Op: op, Params: params})
	return res.Body, f
}

func (h *handle) query(sql string, args ...string) (*Result, *connector.Failure) {
	body, f := h.queryRaw(sql, args...)
	if f != nil {
		return nil, f
	}
	return body.(*Result), nil
}

func (h *handle) queryRaw(sql string, args ...string) (any, *connector.Failure) {
	var list []*string
	for i := range args {
		list = append(list, &args[i])
	}
	b, _ := json.Marshal(list)
	if list == nil {
		b = []byte("[]")
	}
	return h.read(OpQuery, map[string]string{"sql": sql, "args": string(b)})
}

func (h *handle) test() (*TestResult, *connector.Failure) {
	body, f := h.read(OpTest, nil)
	if f != nil {
		return nil, f
	}
	return body.(*TestResult), nil
}

func fstr(f *connector.Failure) string {
	if f == nil {
		return "nil"
	}
	addCorpus(f.Text())
	return f.Tag + ": " + f.Msg
}

// col devuelve el valor de una celda por nombre de columna y fila.
func cell(r *Result, row int, col string) string {
	for i, c := range r.Columns {
		if strings.EqualFold(c.Name, col) {
			if r.Rows[row][i] == nil {
				return "<NULL>"
			}
			return *r.Rows[row][i]
		}
	}
	return "<sin columna>"
}

// ---------- humo ----------

var rd = connSpec{Alias: "ora-rd", User: "secex_rd", TLS: map[string]any{"ca_credential": "ca-a"}, Schemas: []string{"SECEX_OWNER"}}

func (e *env2) rdSpec() connSpec {
	e.copyPKI("ca-a", "ca-a.pem")
	return rd
}

func TestLabHumo(t *testing.T) {
	need(t)
	e := newEnv(t)
	h := e.open(e.rdSpec())
	r, f := h.test()
	if f != nil {
		t.Fatal(fstr(f))
	}
	rec(t, "humo_test", verdict(r.OK && r.ReadOnlyRole && r.TLS == "tcps-verify-full"), fmt.Sprintf("%+v", *r))
	q, f := h.query("SELECT id, nombre FROM secex_owner.items ORDER BY id")
	if f != nil {
		t.Fatal(fstr(f))
	}
	rec(t, "humo_query", verdict(q.RowCount == 5), fmt.Sprintf("filas=%d cols=%v", q.RowCount, q.Columns))
}

func labSQL(t testing.TB, script string) string {
	t.Helper()
	cmd := exec.Command("docker", "exec", "-i", "-e", "NLS_LANG=.AL32UTF8", "secex-ora-full", "sqlplus", "-s", "sys/"+sysPwd+"@//localhost:1521/FREEPDB1 as sysdba")
	cmd.Stdin = strings.NewReader("set pagesize 0 feedback off heading off linesize 300 trimspool on\n" + strings.ReplaceAll(script, "; ", ";\n") + "\nexit\n")
	out, _ := cmd.CombinedOutput()
	return strings.TrimSpace(string(out))
}
