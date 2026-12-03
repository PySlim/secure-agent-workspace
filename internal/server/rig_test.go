package server

// Banco de pruebas multicuenta + autorización. Simula identidades distintas
// inyectando credenciales de proceso; no sustituye la verificación con UIDs reales
// (ver docs: pendiente de dos UIDs reales).

import (
	"bufio"
	"encoding/json"
	"errors"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/secure-executor/internal/accounts"
	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/brevo"
	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/ops"
)

const (
	uAgent     uint32 = 2001 // claude-agent
	uOther     uint32 = 2002 // other-agent
	uApprover  uint32 = 3001 // op-admin (cuentas a y b)
	uApproverB uint32 = 3002 // op-admin-b (solo cuenta b)
	uStranger  uint32 = 9999 // sin identidad
)

const (
	kA = "xkeysib-FAKE-TIENDA-A-000000000001"
	kB = "xkeysib-FAKE-TIENDA-B-000000000002"
	kC = "xkeysib-FAKE-TIENDA-C-000000000003"
	kL = "xkeysib-FAKE-LEGADA-0000000000004"
)

const allRead = `"templates.list","templates.get"`

// claude-agent: lee todo, escribe (prepara) solo en tienda-a. other-agent: solo tienda-b
// (lee y crea). op-admin aprueba a y b; op-admin-b solo b.
const stdPolicy = `{"version":1,
 "identities":[
  {"name":"claude-agent","uid":2001,"role":"agent"},
  {"name":"other-agent","uid":2002,"role":"agent"},
  {"name":"op-admin","uid":3001,"role":"approver"},
  {"name":"op-admin-b","uid":3002,"role":"approver"}],
 "grants":[
  {"identity":"claude-agent","account":"tienda-a","operations":[` + allRead + `,"templates.create","templates.update"]},
  {"identity":"claude-agent","account":"tienda-b","operations":[` + allRead + `]},
  {"identity":"claude-agent","account":"tienda-c","operations":["templates.list"]},
  {"identity":"claude-agent","account":"tienda-d","operations":[` + allRead + `]},
  {"identity":"claude-agent","account":"tienda-e","operations":[` + allRead + `]},
  {"identity":"claude-agent","account":"tienda-f","operations":[` + allRead + `]},
  {"identity":"other-agent","account":"tienda-b","operations":[` + allRead + `,"templates.create"]},
  {"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]},
  {"identity":"op-admin","account":"tienda-b","operations":["operations.approve"]},
  {"identity":"op-admin-b","account":"tienda-b","operations":["operations.approve"]}]}`

func catalogJSON(legacy string) string {
	return `{"version":1,"accounts":[
	 {"id":"acct-a","alias":"tienda-a","name":"Tienda A","enabled":true,"credential":"brevo_a"},
	 {"id":"acct-b","alias":"tienda-b","name":"Tienda B","enabled":true,"credential":"brevo_b"},
	 {"id":"acct-c","alias":"tienda-c","enabled":false,"credential":"brevo_c"},
	 {"id":"acct-d","alias":"tienda-d","enabled":true,"credential":"brevo_d"},
	 {"id":"acct-e","alias":"tienda-e","enabled":true,"credential":"brevo_e"},
	 {"id":"acct-f","alias":"tienda-f","enabled":true,"credential":"brevo_f"}
	]` + legacy + `}`
}

type failingSink struct {
	mu    sync.Mutex
	after int // número de eventos que aceptará antes de fallar (-1: siempre falla)
	n     int
}

func (f *failingSink) Write(audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	if f.after < 0 || f.n > f.after {
		return errors.New("disco lleno")
	}
	return nil
}

type rigOpts struct {
	legacy    string
	policy    string // "" → stdPolicy
	noStore   bool
	noAdmin   bool
	failAudit *failingSink
	storeDir  string // reutilizar para simular reinicios
	creds     string // reutilizar directorio de credenciales
	clk       *clock
	fake      *brevotest.Fake
	client    *brevo.Client // sustituye al cliente del simulado (p. ej. con tiempo agotado corto)
}

type rig struct {
	t       *testing.T
	fake    *brevotest.Fake
	A, B    *brevotest.Store
	srv     *Server
	store   *ops.Store
	logs    *syncBuf
	audBuf  *syncBuf
	creds   string
	stateDr string
	clk     *clock
	agentS  map[uint32]string
	adminS  map[uint32]string
	opts    rigOpts
	mu      sync.Mutex
}

func newRig(t *testing.T, o rigOpts) *rig {
	t.Helper()
	d := o.creds
	if d == "" {
		d = t.TempDir()
		put := func(n, c string) {
			if err := os.WriteFile(filepath.Join(d, n), []byte(c+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		put("brevo_a", kA)
		put("brevo_b", kB)
		put("brevo_c", kC)
		put("brevo_e", "basura")
		put("brevo_l", kL)
		_ = os.Symlink(filepath.Join(d, "brevo_b"), filepath.Join(d, "brevo_f"))
		put(config.CatalogCredential, catalogJSON(o.legacy))
	}
	cat, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}
	pj := o.policy
	if pj == "" {
		pj = stdPolicy
	}
	pol := mustPolicy(t, pj)
	if err := pol.CheckCatalog(cat); err != nil {
		t.Fatal(err)
	}
	fake := o.fake
	if fake == nil {
		fake = brevotest.New(t)
	}
	clk := o.clk
	if clk == nil {
		clk = newClock()
	}
	r := &rig{t: t, fake: fake, A: fake.Store(kA), B: fake.Store(kB), logs: &syncBuf{}, audBuf: &syncBuf{}, creds: d, clk: clk,
		agentS: map[uint32]string{}, adminS: map[uint32]string{}, opts: o}
	var sinks audit.Multi = audit.Multi{audit.NewLines(r.audBuf, "")}
	if o.failAudit != nil {
		sinks = append(sinks, o.failAudit)
	}
	if !o.noStore {
		sd := o.storeDir
		if sd == "" {
			sd = filepath.Join(t.TempDir(), "operations")
		}
		r.stateDr = sd
		r.store, err = ops.Open(sd, StoreLimits(pol), clk.Now)
		if err != nil {
			t.Fatal(err)
		}
	}
	bc := o.client
	if bc == nil {
		bc = fake.Client()
	}
	r.srv = New(Options{Catalog: cat, Resolver: accounts.New(cat, d), Brevo: bc, Logger: log.New(r.logs, "", 0),
		Policy: pol, Store: r.store, AdminChannel: !o.noAdmin, Audit: sinks, Now: clk.Now})
	return r
}

func (r *rig) base(m map[uint32]string, uid uint32, admin bool) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u, ok := m[uid]; ok {
		return u
	}
	h := r.srv.AgentHandler()
	if admin {
		h = r.srv.AdminHandler()
	}
	ts := httptest.NewServer(injectCred(h, auth.Cred{PID: int32(4000 + uid%1000), UID: uid, GID: uid}))
	r.t.Cleanup(ts.Close)
	m[uid] = ts.URL
	return ts.URL
}

// do: canal del agente con la identidad uid.
func (r *rig) do(uid uint32, method, path string, body any) (int, string) {
	r.t.Helper()
	return doReq(r.t, r.base(r.agentS, uid, false), method, path, body)
}

// adm: canal administrativo con la identidad uid.
func (r *rig) adm(uid uint32, method, path string, body any) (int, string) {
	r.t.Helper()
	return doReq(r.t, r.base(r.adminS, uid, true), method, path, body)
}

// get: lectura como claude-agent.
func (r *rig) get(path string) (int, string) { return r.do(uAgent, "GET", path, nil) }

func (r *rig) events() []audit.Event {
	r.t.Helper()
	var out []audit.Event
	sc := bufio.NewScanner(strings.NewReader(r.audBuf.String()))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var e audit.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			r.t.Fatalf("línea de auditoría inválida: %q", sc.Text())
		}
		out = append(out, e)
	}
	return out
}

// findEvent devuelve el último evento con ese nombre (y outcome si no está vacío).
func (r *rig) findEvent(event, outcome string) (audit.Event, bool) {
	evs := r.events()
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Event == event && (outcome == "" || evs[i].Outcome == outcome) {
			return evs[i], true
		}
	}
	return audit.Event{}, false
}

func (r *rig) noLeak(out ...string) {
	r.t.Helper()
	all := r.logs.String() + r.audBuf.String() + strings.Join(out, "\n")
	for _, s := range []string{kA, kB, kC, kL, "xkeysib-", "FAKE-TIENDA", "brevo_a", "brevo_b", "basura"} {
		if strings.Contains(all, s) {
			r.t.Fatalf("aparece %q en respuestas, registros o auditoría", s)
		}
	}
}

// restart simula un reinicio del servicio: nuevo Server y Store sobre el mismo estado.
func (r *rig) restart(o rigOpts) *rig {
	r.t.Helper()
	o.creds, o.storeDir, o.fake, o.clk = r.creds, r.stateDr, r.fake, r.clk
	if o.noStore {
		o.storeDir = ""
	}
	return newRig(r.t, o)
}

var _ = time.Second
