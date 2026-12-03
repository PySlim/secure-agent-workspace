package dbops

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/secure-executor/internal/ops"
	"example.com/secure-executor/internal/secrets"
)

// Todo FICTICIO: conectores, conexiones y cargas no existen; no se ejecuta SQL.

var t0 = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

type clk struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clk) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clk) Advance(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }

func lim() ops.Limits {
	return ops.Limits{TTL: 15 * time.Minute, MaxPendingPerUID: 10, MaxPendingTotal: 100, PreparePerMinute: 10, Retention: 168 * time.Hour, MaxPendingBytes: 1 << 20}
}

func openAt(t *testing.T, dir string, c *clk, red *secrets.Redactor) *Store {
	t.Helper()
	s, err := Open(dir, lim(), red, c.Now)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newStore(t *testing.T) (*Store, string, *clk) {
	t.Helper()
	d := filepath.Join(t.TempDir(), DirName)
	c := &clk{t: t0}
	return openAt(t, d, c, nil), d, c
}

var agent = ops.Requester{Name: "slim", UID: 1000, PID: 4001}
var root = ops.Approver{Name: "root", UID: 0, PID: 5001}

func nop(body string) NewOp {
	return NewOp{Connector: "postgresql", ConnectionID: "conn-0001", Alias: "pg-dev", Operation: "pg.change.prepare", Kind: "update",
		Payload: json.RawMessage(body), EquivKey: "public.clientes"}
}

const body = `{"table":"public.clientes", "set":{"estado":"inactivo"},"where":[{"col":"id","in":[1,2,3]}],"expected_rows":3}`

func mustNew(t *testing.T, s *Store, n NewOp) Record {
	t.Helper()
	r, err := s.New(agent, n, 0)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestNuevaOperacionEsPendienteInmutableYVinculadaASuConexion(t *testing.T) {
	s, d, _ := newStore(t)
	r := mustNew(t, s, nop(body))
	if r.State != Pending || r.Schema != Schema || r.Connector != "postgresql" || r.ConnectionID != "conn-0001" || r.Alias != "pg-dev" ||
		r.Operation != "pg.change.prepare" || r.Kind != "update" || r.Requester != agent || r.Approver != nil {
		t.Fatalf("%+v", r)
	}
	if !r.ExpiresAt.Equal(t0.Add(15 * time.Minute)) {
		t.Fatalf("vencimiento %v", r.ExpiresAt)
	}
	// payload compactado (hash determinista) y hash del sobre
	if strings.Contains(string(r.Payload), " ") && strings.Contains(string(r.Payload), `", "`) {
		t.Fatal("el payload debe almacenarse compactado")
	}
	if r.PayloadSHA256 != (Envelope{V: 1, Connector: "postgresql", ConnectionID: "conn-0001", Alias: "pg-dev", Operation: "pg.change.prepare", Kind: "update", Body: r.Payload}).Hash() {
		t.Fatal("hash del sobre")
	}
	if ents, _ := os.ReadDir(d); len(ents) != 1 || !strings.HasSuffix(ents[0].Name(), ".dbop.json") {
		t.Fatalf("%v", ents)
	}
	fi, _ := os.Stat(filepath.Join(d, r.ID+".dbop.json"))
	if fi.Mode().Perm() != 0600 {
		t.Fatal(fi.Mode())
	}
	// el hash depende de cada campo del sobre: la operación queda ATADA a su conexión
	base := mustNew(t, s, nop(body)).PayloadSHA256
	for name, n := range map[string]NewOp{
		"otra conexión (id)": func() NewOp { x := nop(body); x.ConnectionID = "conn-0002"; return x }(),
		"otro alias":         func() NewOp { x := nop(body); x.Alias = "pg-dev2"; return x }(),
		"otro conector":      func() NewOp { x := nop(body); x.Connector = "oracle"; return x }(),
		"otra operación":     func() NewOp { x := nop(body); x.Operation = "ora.change.prepare"; return x }(),
		"otro tipo":          func() NewOp { x := nop(body); x.Kind = "delete"; return x }(),
		"otro contenido":     nop(strings.Replace(body, "inactivo", "activo", 1)),
	} {
		if mustNew(t, s, n).PayloadSHA256 == base {
			t.Errorf("%s: el hash no cambió", name)
		}
	}
	// la copia devuelta no altera lo almacenado
	r.Payload[0] = 'X'
	if g, _ := s.Get(mustNew(t, s, nop(body)).ID); g.Payload[0] != '{' {
		t.Fatal("copia")
	}
}

func TestSobreYPayloadInvalidos(t *testing.T) {
	s, _, _ := newStore(t)
	for name, n := range map[string]NewOp{
		"conector":      func() NewOp { x := nop(body); x.Connector = "Post gres"; return x }(),
		"id":            func() NewOp { x := nop(body); x.ConnectionID = "X"; return x }(),
		"alias":         func() NewOp { x := nop(body); x.Alias = "PG_DEV"; return x }(),
		"operación":     func() NewOp { x := nop(body); x.Operation = "pgchange"; return x }(),
		"tipo":          func() NewOp { x := nop(body); x.Kind = "Up date"; return x }(),
		"vacío":         nop(``),
		"no JSON":       nop(`no json`),
		"array":         nop(`[1,2]`),
		"escalar":       nop(`"x"`),
		"JSON truncado": nop(`{"a":`),
		"enorme":        nop(`{"a":"` + strings.Repeat("x", MaxPayload) + `"}`),
	} {
		if _, err := s.New(agent, n, 0); err == nil {
			t.Errorf("%s: debía rechazarse", name)
		}
	}
	if len(s.List(nil, "")) != 0 {
		t.Fatal("nada debe haberse guardado")
	}
}

func TestUnSecretoNoPuedeQuedarEnElAlmacen(t *testing.T) {
	red := secrets.Default()
	red.Add("contraseña-ficticia-xyz")
	d := filepath.Join(t.TempDir(), DirName)
	s := openAt(t, d, &clk{t: t0}, red)
	if _, err := s.New(agent, nop(`{"x":"contraseña-ficticia-xyz"}`), 0); !errors.Is(err, ErrBadPayload) {
		t.Fatalf("%v", err)
	}
	if _, err := s.New(agent, nop(`{"x":"xkeysib-ABC"}`), 0); !errors.Is(err, ErrBadPayload) {
		t.Fatalf("%v", err)
	}
	if ents, _ := os.ReadDir(d); len(ents) != 0 {
		t.Fatal("no debe persistirse nada")
	}
}

func TestSelfApprovalHashUsoUnicoYExpiracion(t *testing.T) {
	s, _, c := newStore(t)
	r := mustNew(t, s, nop(body))
	if _, err := s.Begin(r.ID, ops.Approver{Name: "yo", UID: agent.UID}, r.PayloadSHA256); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("self_approval: %v", err)
	}
	if _, err := s.Begin(r.ID, root, strings.Repeat("0", 64)); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("hash: %v", err)
	}
	if _, err := s.Begin("xyz", root, r.PayloadSHA256); !errors.Is(err, ErrBadID) {
		t.Fatal(err)
	}
	if _, err := s.Begin(strings.Repeat("a", 32), root, r.PayloadSHA256); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	b, err := s.Begin(r.ID, root, r.PayloadSHA256)
	if err != nil || b.State != Executing || b.Approver == nil || b.Approver.UID != 0 || b.ApprovedAt == nil || string(b.Payload) != string(r.Payload) {
		t.Fatalf("%v %+v", err, b)
	}
	if _, err := s.Begin(r.ID, root, r.PayloadSHA256); !errors.Is(err, ErrNotPending) {
		t.Fatalf("uso único: %v", err)
	}
	// vencida: no se aprueba
	r2 := mustNew(t, s, nop(body))
	c.Advance(16 * time.Minute)
	if _, err := s.Begin(r2.ID, root, r2.PayloadSHA256); !errors.Is(err, ErrExpired) {
		t.Fatalf("expirada: %v", err)
	}
	if g, _ := s.Get(r2.ID); g.State != Expired || g.Payload != nil || g.FinishedAt == nil {
		t.Fatalf("%+v", g)
	}
}

func TestPendientesVencidasCanceladasYRechazadas(t *testing.T) {
	s, _, c := newStore(t)
	a, b, x := mustNew(t, s, nop(body)), mustNew(t, s, nop(body)), mustNew(t, s, nop(body))
	if _, err := s.Cancel(a.ID, 4242); !errors.Is(err, ErrNotFound) {
		t.Fatalf("la ajena no se revela: %v", err)
	}
	if r, err := s.Cancel(a.ID, agent.UID); err != nil || r.State != Canceled || r.Payload != nil {
		t.Fatalf("%v %+v", err, r)
	}
	if _, err := s.Cancel(a.ID, agent.UID); !errors.Is(err, ErrNotPending) {
		t.Fatal(err)
	}
	if r, err := s.Reject(b.ID, root, "rejected_by_approver"); err != nil || r.State != Rejected || r.Approver == nil {
		t.Fatalf("%v %+v", err, r)
	}
	if _, err := s.Begin(b.ID, root, b.PayloadSHA256); !errors.Is(err, ErrNotPending) {
		t.Fatalf("una rechazada no se ejecuta: %v", err)
	}
	c.Advance(time.Hour)
	if l := s.List(nil, Expired); len(l) != 1 || l[0].ID != x.ID || l[0].Payload != nil {
		t.Fatalf("%v", l)
	}
	uid := uint32(4242)
	if len(s.List(&uid, "")) != 0 || len(s.List(&agent.UID, "")) != 3 {
		t.Fatal("filtro por solicitante")
	}
}

func TestCierresConfirmadosEInciertos(t *testing.T) {
	s, _, _ := newStore(t)
	run := func() Record {
		r := mustNew(t, s, nop(body))
		if _, err := s.Begin(r.ID, root, r.PayloadSHA256); err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := run()
	if err := s.Finish(r.ID, Executed, "", &Evidence{RowsAffected: 3, DurationMs: 12, TargetCheck: "ok", Detail: strings.Repeat("d", 300)}); err != nil {
		t.Fatal(err)
	}
	g, _ := s.Get(r.ID)
	if g.State != Executed || g.Payload != nil || g.Evidence == nil || g.Evidence.RowsAffected != 3 || len(g.Evidence.Detail) != 200 || g.FinishedAt == nil {
		t.Fatalf("%+v", g)
	}
	if err := s.Finish(r.ID, Executed, "", nil); !errors.Is(err, ErrNotPending) {
		t.Fatal("solo se cierra lo que está ejecutándose")
	}
	if err := s.Finish(run().ID, Indeterminate, "", nil); err == nil {
		t.Fatal("Indeterminate solo por FinishUncertain")
	}
	if err := s.Finish(mustNew(t, s, nop(body)).ID, Failed, "x", nil); !errors.Is(err, ErrNotPending) {
		t.Fatal("una pendiente no se cierra sin aprobación")
	}
	u := run()
	if err := s.FinishUncertain(u.ID, "driver_uncertain", &Evidence{Detail: "conexión perdida durante COMMIT"}); err != nil {
		t.Fatal(err)
	}
	if g, _ = s.Get(u.ID); g.State != Indeterminate || g.ErrorCode != "driver_uncertain" || g.Payload == nil || string(g.Payload) != string(r.Payload) {
		t.Fatalf("%+v", g)
	}
	if err := s.Finish("nada", Failed, "x", nil); !errors.Is(err, ErrNotFound) && err == nil {
		t.Fatal(err)
	}
}

func TestIndeterminadaBloqueaConciliaYNoSeDescarta(t *testing.T) {
	s, _, c := newStore(t)
	r := mustNew(t, s, nop(body))
	_, _ = s.Begin(r.ID, root, r.PayloadSHA256)
	_ = s.FinishUncertain(r.ID, "x", nil)
	if _, blocked := s.Blocking("conn-0001", "pg.change.prepare", "public.clientes"); !blocked {
		t.Fatal("debe bloquear una operación equivalente")
	}
	for name, args := range map[string][3]string{"otra conexión": {"conn-0002", "pg.change.prepare", "public.clientes"}, "otra operación": {"conn-0001", "pg.query", "public.clientes"}, "otro recurso": {"conn-0001", "pg.change.prepare", "public.otra"}, "sin clave": {"conn-0001", "pg.change.prepare", ""}} {
		if _, blocked := s.Blocking(args[0], args[1], args[2]); blocked {
			t.Errorf("%s no debe bloquear", name)
		}
	}
	c.Advance(10 * 365 * 24 * time.Hour)
	s.Sweep()
	if _, err := s.Get(r.ID); err != nil {
		t.Fatal("una indeterminada sin conciliar no se descarta jamás")
	}
	if _, err := s.Reconcile(r.ID, root, "applied", "operator-attested", "corto"); !errors.Is(err, ErrBadEvidence) {
		t.Fatalf("%v", err)
	}
	if _, err := s.Reconcile(r.ID, root, "quizás", "operator-attested", "evidencia suficiente aquí"); !errors.Is(err, ErrBadResolution) {
		t.Fatalf("%v", err)
	}
	if _, err := s.Reconcile(r.ID, root, "applied", "operator-attested", "con\x01control en la nota"); !errors.Is(err, ErrBadEvidence) {
		t.Fatal(err)
	}
	if _, err := s.Reconcile(r.ID, root, "applied", "operator-attested", "revisado en la tabla: 3 filas actualizadas"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reconcile(r.ID, root, "not_applied", "operator-attested", "segunda conciliación no válida"); !errors.Is(err, ErrAlreadyReconciled) {
		t.Fatal(err)
	}
	if _, blocked := s.Blocking("conn-0001", "pg.change.prepare", "public.clientes"); blocked {
		t.Fatal("conciliada: ya no bloquea")
	}
	if g, _ := s.Get(r.ID); g.Reconciled == nil || g.Reconciled.EvidenceSHA256 == "" || g.Reconciled.By.UID != 0 || g.Reconciled.Verification != "operator-attested" || g.Payload != nil {
		t.Fatalf("%+v", g)
	}
	s.Sweep()
	if _, err := s.Get(r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("conciliada y antigua: se purga")
	}
	if _, err := s.Reconcile(mustNew(t, s, nop(body)).ID, root, "applied", "operator-attested", "no es indeterminada, evidencia ok"); !errors.Is(err, ErrNotIndeterminate) {
		t.Fatal(err)
	}
}

func TestLimitesOperativos(t *testing.T) {
	d := filepath.Join(t.TempDir(), DirName)
	c := &clk{t: t0}
	l := lim()
	l.MaxPendingPerUID, l.MaxPendingTotal, l.PreparePerMinute, l.MaxPendingBytes = 2, 3, 100, 200
	s, err := Open(d, l, nil, c.Now)
	if err != nil {
		t.Fatal(err)
	}
	small := nop(`{"a":1}`)
	for i := 0; i < 2; i++ {
		if _, err := s.New(agent, small, 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.New(agent, small, 0); !errors.Is(err, ErrLimit) {
		t.Fatalf("por identidad: %v", err)
	}
	if _, err := s.New(ops.Requester{Name: "otro", UID: 2000}, small, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.New(ops.Requester{Name: "otro2", UID: 2001}, small, 0); !errors.Is(err, ErrLimit) {
		t.Fatalf("total: %v", err)
	}
	// por minuto y por bytes
	d2 := filepath.Join(t.TempDir(), DirName)
	l.MaxPendingPerUID, l.MaxPendingTotal, l.PreparePerMinute, l.MaxPendingBytes = 100, 100, 2, 100
	s2, _ := Open(d2, l, nil, c.Now)
	_, _ = s2.New(agent, small, 0)
	_, _ = s2.New(agent, small, 0)
	if _, err := s2.New(agent, small, 0); !errors.Is(err, ErrLimit) {
		t.Fatalf("por minuto: %v", err)
	}
	c.Advance(2 * time.Minute)
	if _, err := s2.New(agent, nop(`{"a":"`+strings.Repeat("x", 120)+`"}`), 0); !errors.Is(err, ErrLimit) {
		t.Fatalf("bytes: %v", err)
	}
}

// ---------- integridad, registros ilegibles y reinicio ----------

func TestAlteracionEnDiscoSeDetecta(t *testing.T) {
	for name, mut := range map[string]func(string) string{
		"contenido": func(s string) string { return strings.Replace(s, "inactivo", "ACTIVOxx", 1) },
		"otra conexión": func(s string) string {
			return strings.Replace(s, `"connection_id":"conn-0001"`, `"connection_id":"conn-0002"`, 1)
		},
		"otro alias": func(s string) string { return strings.Replace(s, `"alias":"pg-dev"`, `"alias":"pg-prod"`, 1) },
		"otra operación": func(s string) string {
			return strings.Replace(s, `"operation":"pg.change.prepare"`, `"operation":"ora.change.prepare"`, 1)
		},
		"otro tipo": func(s string) string { return strings.Replace(s, `"kind":"update"`, `"kind":"delete"`, 1) },
		"otro conector": func(s string) string {
			return strings.Replace(s, `"connector":"postgresql"`, `"connector":"oracle"`, 1)
		},
		"hash":   func(s string) string { return strings.Replace(s, `"payload_sha256":"`, `"payload_sha256":"0`, 1) },
		"tamaño": func(s string) string { return strings.Replace(s, `"payload_bytes":`, `"payload_bytes":1`, 1) },
	} {
		s, d, c := newStore(t)
		r := mustNew(t, s, nop(body))
		p := filepath.Join(d, r.ID+".dbop.json")
		raw, _ := os.ReadFile(p)
		m := mut(string(raw))
		if m == string(raw) {
			t.Fatalf("%s: la mutación no cambió nada", name)
		}
		if err := os.WriteFile(p, []byte(m), 0600); err != nil {
			t.Fatal(err)
		}
		s2 := openAt(t, d, c, nil)
		if g, err := s2.Get(r.ID); err != nil || g.State != Tampered || g.Payload != nil {
			t.Errorf("%s: %v %+v", name, err, g)
			continue
		}
		if _, err := s2.Begin(r.ID, root, r.PayloadSHA256); !errors.Is(err, ErrTampered) {
			t.Errorf("%s: un registro alterado no se aprueba: %v", name, err)
		}
	}
}

func TestAlteracionEnMemoriaSeDetectaAlAprobar(t *testing.T) {
	s, _, _ := newStore(t)
	r := mustNew(t, s, nop(body))
	s.mu.Lock()
	s.recs[r.ID].Payload = json.RawMessage(`{"table":"public.otra"}`)
	s.mu.Unlock()
	if _, err := s.Begin(r.ID, root, r.PayloadSHA256); !errors.Is(err, ErrTampered) {
		t.Fatalf("%v", err)
	}
	if g, _ := s.Get(r.ID); g.State != Tampered {
		t.Fatal(g.State)
	}
}

func TestRegistrosIlegiblesSeIgnoranSinTocarlos(t *testing.T) {
	s, d, c := newStore(t)
	good := mustNew(t, s, nop(body))
	id := strings.Repeat("a", 32)
	write := func(name, content string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(d, name), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(id+".dbop.json", "no es json", 0600)
	write(strings.Repeat("b", 32)+".dbop.json", `{"schema":"otro/9","id":"`+strings.Repeat("b", 32)+`"}`, 0600)
	write(strings.Repeat("c", 32)+".dbop.json", `{"schema":"secex.dbop/1","id":"`+strings.Repeat("d", 32)+`"}`, 0600) // id ≠ nombre
	write(strings.Repeat("e", 32)+".dbop.json", `{}`, 0644)                                                           // permisos laxos
	write("zzz.dbop.json", `{}`, 0600)                                                                                // nombre inválido
	write("README.txt", "ajeno", 0600)
	_ = os.Symlink(filepath.Join(d, "README.txt"), filepath.Join(d, strings.Repeat("f", 32)+".dbop.json"))
	s2 := openAt(t, d, c, nil)
	if len(s2.Warnings) != 7 {
		t.Fatalf("avisos: %v", s2.Warnings)
	}
	if len(s2.List(nil, "")) != 1 {
		t.Fatal("solo el registro válido debe cargarse")
	}
	if _, err := s2.Get(good.ID); err != nil {
		t.Fatal(err)
	}
	// nada de lo ilegible se borra ni se modifica
	for _, n := range []string{id + ".dbop.json", "README.txt", "zzz.dbop.json"} {
		if _, err := os.Stat(filepath.Join(d, n)); err != nil {
			t.Errorf("%s: no debe borrarse", n)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(d, id+".dbop.json")); string(b) != "no es json" {
		t.Fatal("no debe reescribirse")
	}
}

func TestReinicioConservaPendientesYNuncaReintentaEjecuciones(t *testing.T) {
	s, d, c := newStore(t)
	pend := mustNew(t, s, nop(body))
	run := mustNew(t, s, nop(body))
	done := mustNew(t, s, nop(body))
	if _, err := s.Begin(run.ID, root, run.PayloadSHA256); err != nil { // «executing» al caer el servicio
		t.Fatal(err)
	}
	_, _ = s.Begin(done.ID, root, done.PayloadSHA256)
	_ = s.Finish(done.ID, Executed, "", &Evidence{RowsAffected: 3})
	// reinicio
	s2 := openAt(t, d, c, nil)
	if len(s2.Warnings) != 0 {
		t.Fatal(s2.Warnings)
	}
	if g, _ := s2.Get(pend.ID); g.State != Pending || string(g.Payload) != string(pend.Payload) || g.PayloadSHA256 != pend.PayloadSHA256 {
		t.Fatalf("%+v", g)
	}
	g, _ := s2.Get(run.ID)
	if g.State != Indeterminate || g.ErrorCode != "interrupted_during_execution" || g.Payload == nil || string(g.Payload) != string(run.Payload) {
		t.Fatalf("executing → indeterminate, sin reintento: %+v", g)
	}
	if _, err := s2.Begin(run.ID, root, run.PayloadSHA256); !errors.Is(err, ErrNotPending) {
		t.Fatalf("no se reejecuta: %v", err)
	}
	if g, _ = s2.Get(done.ID); g.State != Executed || g.Evidence == nil || g.Evidence.RowsAffected != 3 {
		t.Fatalf("%+v", g)
	}
	// la pendiente aprobada tras el reinicio usa los bytes originales
	if b, err := s2.Begin(pend.ID, root, pend.PayloadSHA256); err != nil || string(b.Payload) != string(pend.Payload) {
		t.Fatalf("%v", err)
	}
	// un temporal interrumpido se limpia; no queda basura
	_ = os.WriteFile(filepath.Join(d, pend.ID+".dbop.wip"), []byte("parcial"), 0600)
	_ = openAt(t, d, c, nil)
	if _, err := os.Stat(filepath.Join(d, pend.ID+".dbop.wip")); err == nil {
		t.Fatal("el temporal debe eliminarse")
	}
}

func TestPendienteVencidaTrasReinicioNoSeEjecuta(t *testing.T) {
	s, d, c := newStore(t)
	r := mustNew(t, s, nop(body))
	c.Advance(20 * time.Minute)
	s2 := openAt(t, d, c, nil)
	if _, err := s2.Begin(r.ID, root, r.PayloadSHA256); !errors.Is(err, ErrExpired) {
		t.Fatalf("%v", err)
	}
}

func TestRetencionPurgaLoTerminalAntiguo(t *testing.T) {
	s, d, c := newStore(t)
	r := mustNew(t, s, nop(body))
	_, _ = s.Cancel(r.ID, agent.UID)
	c.Advance(169 * time.Hour)
	s.Sweep()
	if _, err := s.Get(r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("debe purgarse")
	}
	if ents, _ := os.ReadDir(d); len(ents) != 0 {
		t.Fatal(ents)
	}
}

func TestAprobacionesSimultaneasSoloUnaGana(t *testing.T) {
	s, _, _ := newStore(t)
	r := mustNew(t, s, nop(body))
	var wg sync.WaitGroup
	var ok int
	var mu sync.Mutex
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Begin(r.ID, root, r.PayloadSHA256); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("ganadoras: %d", ok)
	}
}

// ---------- aislamiento de operations-db/ ----------

func TestOpenRechazaDirectoriosQueNoSonSuyos(t *testing.T) {
	c := &clk{t: t0}
	if _, err := Open("relativo/operations-db", lim(), nil, c.Now); !errors.Is(err, ErrWrongStore) {
		t.Fatalf("%v", err)
	}
	if _, err := Open(filepath.Join(t.TempDir(), "operations"), lim(), nil, c.Now); !errors.Is(err, ErrWrongStore) {
		t.Fatalf("el nombre «operations» es el almacén de Brevo: %v", err)
	}
	loose := filepath.Join(t.TempDir(), DirName)
	_ = os.MkdirAll(loose, 0755)
	_ = os.Chmod(loose, 0755)
	if _, err := Open(loose, lim(), nil, c.Now); !errors.Is(err, ErrWrongStore) {
		t.Fatalf("permisos laxos: %v", err)
	}
	// un directorio que contiene registros de Brevo no es nuestro
	mixed := filepath.Join(t.TempDir(), DirName)
	_ = os.MkdirAll(mixed, 0700)
	_ = os.WriteFile(filepath.Join(mixed, strings.Repeat("a", 32)+".json"), []byte("{}"), 0600)
	if _, err := Open(mixed, lim(), nil, c.Now); !errors.Is(err, ErrWrongStore) {
		t.Fatalf("registros de Brevo: %v", err)
	}
	// enlace simbólico
	real := filepath.Join(t.TempDir(), "real")
	_ = os.MkdirAll(real, 0700)
	link := filepath.Join(t.TempDir(), DirName)
	_ = os.Symlink(real, link)
	if _, err := Open(link, lim(), nil, c.Now); err == nil {
		t.Fatal("un enlace simbólico no es un directorio válido")
	}
}

// Un binario v0.2 (el código de internal/ops) NO debe interpretar ni borrar operaciones de bases de datos,
// ni siquiera si por error apuntara a este directorio; y el almacén nuevo no toca el de Brevo.
func TestUnBinarioV02NoInterpretaNiBorraOperacionesDeBD(t *testing.T) {
	s, d, c := newStore(t)
	var ids []string
	for i := 0; i < 3; i++ {
		r := mustNew(t, s, nop(body))
		ids = append(ids, r.ID)
	}
	done := mustNew(t, s, nop(body))
	_, _ = s.Cancel(done.ID, agent.UID) // terminal: v0.2 la purgaría por retención si la reconociera
	_ = os.WriteFile(filepath.Join(d, ids[0]+".dbop.wip"), []byte("temporal"), 0600)
	before := snapshot(t, d)

	// v0.2 con retención de 1 hora y el reloj 10 años después
	late := func() time.Time { return c.Now().Add(10 * 365 * 24 * time.Hour) }
	old, err := ops.Open(d, ops.Limits{TTL: time.Minute, Retention: time.Hour}, late)
	if err != nil {
		t.Fatal(err)
	}
	old.Sweep()
	if n := len(old.List(nil, "")); n != 0 {
		t.Fatalf("v0.2 no debe interpretar ningún registro de BD: vio %d", n)
	}
	if len(old.Warnings) < 5 {
		t.Fatalf("v0.2 debe descartarlos por nombre: %v", old.Warnings)
	}
	for _, id := range ids {
		if _, err := old.Get(id); err == nil {
			t.Fatal("v0.2 no debe encontrar operaciones de BD")
		}
	}
	after := snapshot(t, d)
	if len(before) != len(after) {
		t.Fatalf("v0.2 borró o creó archivos: %v → %v", before, after)
	}
	for n, b := range before {
		if after[n] != b {
			t.Errorf("v0.2 modificó %s", n)
		}
	}
}

func snapshot(t *testing.T, d string) map[string]string {
	t.Helper()
	m := map[string]string{}
	ents, _ := os.ReadDir(d)
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join(d, e.Name()))
		m[e.Name()] = string(b)
	}
	return m
}

func TestElAlmacenDeBDNoTocaElDeBrevo(t *testing.T) {
	root0 := t.TempDir()
	brevoDir := filepath.Join(root0, "operations")
	c := &clk{t: t0}
	bs, err := ops.Open(brevoDir, ops.Limits{TTL: time.Minute}, c.Now)
	if err != nil {
		t.Fatal(err)
	}
	br, err := bs.New(ops.Requester{Name: "x", UID: 1}, ops.Payload{V: 1, Kind: ops.Create, AccountID: "acct-a", Alias: "tienda-a", Name: "N", Subject: "S", SenderEmail: "a@b.test", HTML: "<html>x</html>"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, brevoDir)
	ds := openAt(t, filepath.Join(root0, DirName), c, nil)
	mustNew(t, ds, nop(body))
	c.Advance(20 * 365 * 24 * time.Hour)
	ds.Sweep()
	if after := snapshot(t, brevoDir); len(after) != len(before) || after[br.ID+".json"] != before[br.ID+".json"] {
		t.Fatal("el almacén de BD no debe tocar el de Brevo")
	}
	if _, err := ds.Get(br.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("el almacén de BD no ve operaciones de Brevo")
	}
	// y el nombre de archivo de BD nunca coincide con el patrón de Brevo
	for n := range snapshot(t, filepath.Join(root0, DirName)) {
		if brevoFile.MatchString(n) {
			t.Fatalf("nombre compatible con v0.2: %s", n)
		}
	}
}
