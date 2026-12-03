package ops

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type clk struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clk) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clk) add(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }
func newClk() *clk                 { return &clk{t: time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)} }

var lim = Limits{TTL: 15 * time.Minute, MaxPendingPerUID: 3, MaxPendingTotal: 5, PreparePerMinute: 100, Retention: time.Hour, MaxPendingBytes: 1 << 20}

func open(t *testing.T, c *clk, l Limits) (*Store, string) {
	t.Helper()
	d := filepath.Join(t.TempDir(), "operations")
	s, err := Open(d, l, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return s, d
}

func payload(html string) Payload {
	return Payload{V: 1, Kind: Create, AccountID: "acct-a", Alias: "tienda-a", Name: "N", Subject: "S", SenderEmail: "a@b.test", HTML: html}
}

var agent = Requester{Name: "claude-agent", UID: 2001, PID: 10}
var admin = Approver{Name: "op-admin", UID: 3001, PID: 20}

// El formato canónico es un contrato: si cambia, las aprobaciones existentes dejan de valer.
func TestFormatoCanonicoCongelado(t *testing.T) {
	p := Payload{V: 1, Kind: Update, AccountID: "acct-a", Alias: "tienda-a", TemplateID: 7, Name: "N", Subject: "S", HTML: "<html>x</html>", BaseSHA256: strings.Repeat("b", 64)}
	want := `{"v":1,"kind":"update","account_id":"acct-a","alias":"tienda-a","template_id":7,"name":"N","subject":"S","sender_email":"","sender_name":"","html":"\u003chtml\u003ex\u003c/html\u003e","base_sha256":"` + strings.Repeat("b", 64) + `"}`
	if string(p.Canonical()) != want {
		t.Fatalf("\n%s\n%s", p.Canonical(), want)
	}
	if p.Hash() != HashBytes([]byte(want)) || len(p.Hash()) != 64 {
		t.Fatal("hash")
	}
}

func TestHashDependeDeCadaCampo(t *testing.T) {
	base := payload("<html>hola</html>")
	h := base.Hash()
	for name, mut := range map[string]func(*Payload){
		"v": func(p *Payload) { p.V = 2 }, "kind": func(p *Payload) { p.Kind = Update }, "account": func(p *Payload) { p.AccountID = "acct-b" },
		"alias": func(p *Payload) { p.Alias = "otra" }, "template": func(p *Payload) { p.TemplateID = 1 }, "name": func(p *Payload) { p.Name = "x" },
		"subject": func(p *Payload) { p.Subject = "x" }, "email": func(p *Payload) { p.SenderEmail = "x@y.z" }, "sname": func(p *Payload) { p.SenderName = "x" },
		"html": func(p *Payload) { p.HTML += " " }, "base": func(p *Payload) { p.BaseSHA256 = "x" },
	} {
		p := base
		mut(&p)
		if p.Hash() == h {
			t.Errorf("el campo %s no afecta al hash", name)
		}
	}
}

func TestNewPersisteInmutableYCopiaElPayload(t *testing.T) {
	c := newClk()
	s, dir := open(t, c, lim)
	p := payload("<html>original</html>")
	rec, err := s.New(agent, p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.ID) != 32 || !ValidID(rec.ID) || rec.State != Pending || rec.PayloadSHA256 != p.Hash() || rec.ExpiresAt.Sub(rec.CreatedAt) != 15*time.Minute {
		t.Fatalf("%+v", rec)
	}
	// mutar lo devuelto o el original no altera lo almacenado
	rec.Payload.HTML = "ALTERADO"
	p.HTML = "ALTERADO"
	got, _ := s.Get(rec.ID)
	if got.Payload.HTML != "<html>original</html>" {
		t.Fatal("el almacén debe ser inmutable frente a mutaciones externas")
	}
	fi, _ := os.Stat(filepath.Join(dir, rec.ID+".json"))
	di, _ := os.Stat(dir)
	if fi.Mode().Perm() != 0600 || di.Mode().Perm() != 0700 {
		t.Fatalf("permisos %v %v", fi.Mode().Perm(), di.Mode().Perm())
	}
	// IDs únicos e impredecibles
	seen := map[string]bool{rec.ID: true}
	for i := 0; i < 2; i++ {
		r2, err := s.New(Requester{Name: "x", UID: uint32(10 + i)}, payload("<html>x</html>"), 0)
		if err != nil || seen[r2.ID] {
			t.Fatalf("id repetido o error %v", err)
		}
		seen[r2.ID] = true
	}
}

func TestBeginUsoUnicoYVerificaciones(t *testing.T) {
	c := newClk()
	s, _ := open(t, c, lim)
	rec, _ := s.New(agent, payload("<html>hola</html>"), 0)
	if _, err := s.Begin(rec.ID, Approver{Name: "yo", UID: agent.UID}, rec.PayloadSHA256); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("autoaprobación: %v", err)
	}
	if _, err := s.Begin(rec.ID, admin, strings.Repeat("0", 64)); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("hash: %v", err)
	}
	if _, err := s.Begin("zz", admin, rec.PayloadSHA256); !errors.Is(err, ErrBadID) {
		t.Fatalf("id: %v", err)
	}
	if _, err := s.Begin(strings.Repeat("a", 32), admin, rec.PayloadSHA256); !errors.Is(err, ErrNotFound) {
		t.Fatalf("inexistente: %v", err)
	}
	r2, err := s.Begin(rec.ID, admin, rec.PayloadSHA256)
	if err != nil || r2.State != Executing || r2.Approver.UID != admin.UID || r2.ApprovedAt == nil {
		t.Fatalf("%v %+v", err, r2)
	}
	if _, err = s.Begin(rec.ID, admin, rec.PayloadSHA256); !errors.Is(err, ErrNotPending) {
		t.Fatalf("segundo uso: %v", err)
	}
	if err = s.Finish(rec.ID, Executed, "", 5); err != nil {
		t.Fatal(err)
	}
	fin, _ := s.Get(rec.ID)
	if fin.State != Executed || fin.Payload != nil || fin.ResultID != 5 || fin.FinishedAt == nil {
		t.Fatalf("%+v", fin)
	}
	if err = s.Finish(rec.ID, Failed, "x", 0); !errors.Is(err, ErrNotPending) {
		t.Fatalf("no se cierra dos veces: %v", err)
	}
}

func TestBeginConcurrenteSoloUnoGana(t *testing.T) {
	c := newClk()
	s, _ := open(t, c, lim)
	rec, _ := s.New(agent, payload("<html>hola</html>"), 0)
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Begin(rec.ID, admin, rec.PayloadSHA256); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("ganadores: %d", wins)
	}
}

func TestExpiracionYBarrido(t *testing.T) {
	c := newClk()
	s, dir := open(t, c, lim)
	rec, _ := s.New(agent, payload("<html>hola</html>"), 0)
	c.add(15*time.Minute - time.Second)
	if g, _ := s.Get(rec.ID); g.State != Pending {
		t.Fatal("aún vigente")
	}
	c.add(time.Second)
	if _, err := s.Begin(rec.ID, admin, rec.PayloadSHA256); !errors.Is(err, ErrExpired) {
		t.Fatalf("%v", err)
	}
	g, _ := s.Get(rec.ID)
	if g.State != Expired || g.Payload != nil {
		t.Fatalf("%+v", g)
	}
	b, _ := os.ReadFile(filepath.Join(dir, rec.ID+".json"))
	if strings.Contains(string(b), "hola") {
		t.Fatal("contenido no purgado del disco")
	}
	// retención: las terminales antiguas se eliminan
	c.add(2 * time.Hour)
	s.Sweep()
	if _, err := s.Get(rec.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("debió eliminarse: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, rec.ID+".json")); err == nil {
		t.Fatal("archivo no eliminado")
	}
}

func TestCancelYRejectRespetanPropietarioYEstado(t *testing.T) {
	c := newClk()
	s, _ := open(t, c, lim)
	rec, _ := s.New(agent, payload("<html>hola</html>"), 0)
	if _, err := s.Cancel(rec.ID, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("otro solicitante no puede cancelar ni saber que existe: %v", err)
	}
	if r, err := s.Cancel(rec.ID, agent.UID); err != nil || r.State != Canceled || r.Payload != nil {
		t.Fatalf("%v %+v", err, r)
	}
	if _, err := s.Cancel(rec.ID, agent.UID); !errors.Is(err, ErrNotPending) {
		t.Fatal(err)
	}
	if _, err := s.Reject(rec.ID, admin, "x"); !errors.Is(err, ErrNotPending) {
		t.Fatal(err)
	}
	r2, _ := s.New(agent, payload("<html>otra</html>"), 0)
	if r, err := s.Reject(r2.ID, admin, "rejected_by_approver"); err != nil || r.State != Rejected || r.Approver.Name != "op-admin" || r.ErrorCode != "rejected_by_approver" {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestLimites(t *testing.T) {
	c := newClk()
	l := Limits{TTL: time.Hour, MaxPendingPerUID: 2, MaxPendingTotal: 3, PreparePerMinute: 4, MaxPendingBytes: 100}
	s, _ := open(t, c, l)
	big := func(n int) Payload { return payload(strings.Repeat("x", n)) }
	for i := 0; i < 2; i++ {
		if _, err := s.New(agent, big(10), 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.New(agent, big(10), 0); !errors.Is(err, ErrLimit) {
		t.Fatalf("por UID: %v", err)
	}
	if _, err := s.New(Requester{Name: "o", UID: 2}, big(10), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.New(Requester{Name: "p", UID: 3}, big(10), 0); !errors.Is(err, ErrLimit) {
		t.Fatalf("total: %v", err)
	}
	// bytes: 3 × 10 usados; 100 máximo
	s2, _ := open(t, c, Limits{TTL: time.Hour, MaxPendingBytes: 100})
	if _, err := s2.New(agent, big(60), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.New(agent, big(60), 0); !errors.Is(err, ErrLimit) {
		t.Fatalf("bytes: %v", err)
	}
	// tasa por minuto (cancelar no devuelve cupo) y se restablece con el tiempo
	s3, _ := open(t, c, Limits{TTL: time.Hour, PreparePerMinute: 2})
	for i := 0; i < 2; i++ {
		r, err := s3.New(agent, big(15), 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = s3.Cancel(r.ID, agent.UID)
	}
	if _, err := s3.New(agent, big(15), 0); !errors.Is(err, ErrLimit) {
		t.Fatalf("tasa: %v", err)
	}
	c.add(61 * time.Second)
	if _, err := s3.New(agent, big(15), 0); err != nil {
		t.Fatalf("tras el minuto: %v", err)
	}
}

func TestReinicioYRecuperacion(t *testing.T) {
	c := newClk()
	d := filepath.Join(t.TempDir(), "operations")
	s, _ := Open(d, lim, c.now)
	pend, _ := s.New(agent, payload("<html>pend</html>"), 0)
	exec, _ := s.New(agent, payload("<html>exec</html>"), 0)
	done, _ := s.New(agent, payload("<html>done</html>"), 0)
	_, _ = s.Begin(exec.ID, admin, exec.PayloadSHA256) // queda «executing» (caída)
	_, _ = s.Begin(done.ID, admin, done.PayloadSHA256)
	_ = s.Finish(done.ID, Executed, "", 3)
	// restos de una escritura interrumpida
	_ = os.WriteFile(filepath.Join(d, pend.ID+".json.tmp"), []byte("{"), 0600)

	s2, err := Open(d, lim, c.now)
	if err != nil {
		t.Fatal(err)
	}
	st := func(id string) State { r, _ := s2.Get(id); return r.State }
	if st(pend.ID) != Pending || st(exec.ID) != Indeterminate || st(done.ID) != Executed {
		t.Fatalf("%s %s %s", st(pend.ID), st(exec.ID), st(done.ID))
	}
	if _, err := os.Stat(filepath.Join(d, pend.ID+".json.tmp")); err == nil {
		t.Error("el temporal debe eliminarse")
	}
	if _, err := s2.Begin(exec.ID, admin, exec.PayloadSHA256); !errors.Is(err, ErrNotPending) {
		t.Fatalf("una ejecución interrumpida nunca se reintenta: %v", err)
	}
	if _, err := s2.Begin(pend.ID, admin, pend.PayloadSHA256); err != nil {
		t.Fatalf("la pendiente sigue vigente: %v", err)
	}
	// el estado «indeterminate» quedó persistido (no solo en memoria)
	s3, _ := Open(d, lim, c.now)
	if r, _ := s3.Get(exec.ID); r.State != Indeterminate {
		t.Fatal("no persistido")
	}
}

func TestOpenRechazaDirectorioLaxoYArchivosSospechosos(t *testing.T) {
	c := newClk()
	base := t.TempDir()
	lax := filepath.Join(base, "lax")
	_ = os.Mkdir(lax, 0755)
	_ = os.Chmod(lax, 0755)
	if _, err := Open(lax, lim, c.now); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("%v", err)
	}
	if _, err := Open("relativo/dir", lim, c.now); err == nil {
		t.Fatal("ruta relativa")
	}
	// enlace simbólico como directorio
	real := filepath.Join(base, "real")
	_ = os.Mkdir(real, 0700)
	_ = os.Symlink(real, filepath.Join(base, "enlace"))
	if _, err := Open(filepath.Join(base, "enlace"), lim, c.now); err == nil {
		t.Fatal("enlace simbólico como directorio")
	}
	// archivos: nombre raro, permisos laxos, JSON inválido, id distinto
	d := filepath.Join(base, "ok")
	s, _ := Open(d, lim, c.now)
	good, _ := s.New(agent, payload("<html>hola</html>"), 0)
	_ = os.WriteFile(filepath.Join(d, "nombre-raro.json"), []byte("{}"), 0600)
	_ = os.WriteFile(filepath.Join(d, strings.Repeat("b", 32)+".json"), []byte("{no json"), 0600)
	other, _ := s.New(agent, payload("<html>otra</html>"), 0)
	b, _ := os.ReadFile(filepath.Join(d, other.ID+".json"))
	_ = os.WriteFile(filepath.Join(d, strings.Repeat("c", 32)+".json"), b, 0600) // contenido de otro ID
	_ = os.Chmod(filepath.Join(d, other.ID+".json"), 0666)
	s2, err := Open(d, lim, c.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(s2.Warnings) != 4 {
		t.Fatalf("advertencias: %v", s2.Warnings)
	}
	if _, err := s2.Get(good.ID); err != nil {
		t.Fatal("la operación válida debe cargarse")
	}
	if _, err := s2.Get(other.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("la de permisos laxos se ignora")
	}
}

func TestAlteracionEnDiscoMarcaTampered(t *testing.T) {
	c := newClk()
	d := filepath.Join(t.TempDir(), "operations")
	s, _ := Open(d, lim, c.now)
	rec, _ := s.New(agent, payload("<html>original</html>"), 0)
	p := filepath.Join(d, rec.ID+".json")
	b, _ := os.ReadFile(p)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m["payload"].(map[string]any)["html"] = "<html>ATACADO</html>"
	nb, _ := json.Marshal(m)
	_ = os.WriteFile(p, nb, 0600)
	s2, _ := Open(d, lim, c.now)
	if _, err := s2.Begin(rec.ID, admin, rec.PayloadSHA256); !errors.Is(err, ErrTampered) {
		t.Fatalf("%v", err)
	}
	// alterar el hash para que «coincida» con el contenido alterado tampoco sirve:
	// el hash aprobado por el operador es el original
	m["payload_sha256"] = (&Payload{V: 1, Kind: Create, AccountID: "acct-a", Alias: "tienda-a", Name: "N", Subject: "S", SenderEmail: "a@b.test", HTML: "<html>ATACADO</html>"}).Hash()
	m["html_sha256"] = HashString("<html>ATACADO</html>")
	nb, _ = json.Marshal(m)
	_ = os.WriteFile(p, nb, 0600)
	s3, _ := Open(d, lim, c.now)
	if _, err := s3.Begin(rec.ID, admin, rec.PayloadSHA256); err == nil {
		t.Fatal("el hash que el operador aprobó ya no coincide: no debe ejecutarse")
	}
}

func TestIDsInvalidosNoTocanElSistemaDeArchivos(t *testing.T) {
	c := newClk()
	s, dir := open(t, c, lim)
	outside := filepath.Join(filepath.Dir(dir), "secreto.json")
	_ = os.WriteFile(outside, []byte(`{"id":"x"}`), 0600)
	for _, id := range []string{"../secreto", "..%2fsecreto", "", "A", strings.Repeat("a", 31), strings.Repeat("a", 33), strings.Repeat("A", 32), "a/b", "a\x00b"} {
		if _, err := s.Get(id); !errors.Is(err, ErrBadID) {
			t.Errorf("%q: %v", id, err)
		}
		if _, err := s.Cancel(id, 1); !errors.Is(err, ErrBadID) {
			t.Errorf("cancel %q: %v", id, err)
		}
		if _, err := s.Begin(id, admin, "x"); !errors.Is(err, ErrBadID) {
			t.Errorf("begin %q: %v", id, err)
		}
	}
	if b, _ := os.ReadFile(outside); string(b) != `{"id":"x"}` {
		t.Fatal("archivo externo alterado")
	}
}

func TestListFiltros(t *testing.T) {
	c := newClk()
	s, _ := open(t, c, Limits{TTL: time.Hour})
	a, _ := s.New(agent, payload("<html>a</html>"), 0)
	c.add(time.Second)
	b, _ := s.New(Requester{Name: "o", UID: 7}, payload("<html>b</html>"), 0)
	_, _ = s.Cancel(a.ID, agent.UID)
	uid := agent.UID
	if l := s.List(&uid, ""); len(l) != 1 || l[0].ID != a.ID || l[0].Payload != nil {
		t.Fatalf("%+v", l)
	}
	if l := s.List(nil, Pending); len(l) != 1 || l[0].ID != b.ID {
		t.Fatalf("%+v", l)
	}
	if l := s.List(nil, ""); len(l) != 2 || l[0].ID != b.ID {
		t.Fatalf("orden (más recientes primero): %+v", l)
	}
}
