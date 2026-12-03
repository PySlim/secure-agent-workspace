// Package brevotest es un Brevo simulado SOLO para pruebas. Cada API Key tiene su
// propio almacén de plantillas, de modo que mezclar cuentas se detecta (datos
// distintos, llamadas contadas por almacén, clave desconocida → 401).
// Las claves usadas deben ser ficticias.
package brevotest

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/secure-executor/internal/brevo"
)

type Call struct {
	Method, Path, Query, APIKey, Accept, ContentType string
	Body                                             []byte
}

type Tpl struct {
	ID            int
	Name, Subject string
	Active        bool
	HTML          string
	Sender        json.RawMessage
}

type Fake struct {
	mu      sync.Mutex
	stores  map[string]*Store
	unknown []Call
	srv     *httptest.Server
}

type Store struct {
	f       *Fake
	Key     string
	tpls    map[int]*Tpl
	next    int
	calls   []Call
	fail    map[string]int
	badList bool
	putKeys []string
	lose    map[string]string // método → modo de pérdida de respuesta (tras APLICAR la escritura)
}

// New arranca el simulado (se detiene solo al terminar la prueba).
func New(t testing.TB) *Fake {
	f := &Fake{stores: map[string]*Store{}}
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

// Store devuelve (creándolo) el almacén de la API Key indicada.
func (f *Fake) Store(key string) *Store {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.stores[key]
	if s == nil {
		s = &Store{f: f, Key: key, tpls: map[int]*Tpl{}, next: 1, fail: map[string]int{}}
		f.stores[key] = s
	}
	return s
}

// UnknownCalls son las peticiones con una API Key que no corresponde a ningún almacén.
func (f *Fake) UnknownCalls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Call(nil), f.unknown...)
}

// TotalCalls cuenta todas las peticiones recibidas.
func (f *Fake) TotalCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := len(f.unknown)
	for _, s := range f.stores {
		n += len(s.calls)
	}
	return n
}

// Client devuelve un cliente Brevo con la URL de producción, redirigida al simulado.
func (f *Fake) Client() *brevo.Client {
	target, _ := url.Parse(f.srv.URL)
	return &brevo.Client{BaseURL: brevo.DefaultBaseURL, HTTP: &http.Client{Timeout: 10 * time.Second, Transport: redirect{target}}}
}

type redirect struct{ target *url.URL }

func (rt redirect) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != "api.brevo.com" || !strings.HasPrefix(req.URL.Path, "/v3/smtp/templates") {
		return nil, fmt.Errorf("destino inesperado: %s", req.URL.Redacted())
	}
	r2 := req.Clone(req.Context())
	r2.URL.Scheme, r2.URL.Host = rt.target.Scheme, rt.target.Host
	return http.DefaultTransport.RoundTrip(r2)
}

// ---- API de almacén (segura para concurrencia) ----

func (s *Store) Add(name, subject string, active bool, html string) int {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	id := s.next
	s.next++
	s.tpls[id] = &Tpl{ID: id, Name: name, Subject: subject, Active: active, HTML: html, Sender: json.RawMessage(`{"name":"Remitente","email":"ok@example.com"}`)}
	return id
}

// Modos de pérdida de respuesta: la escritura SE APLICA en el almacén y luego la respuesta se
// pierde o se corrompe (lo que ocurre cuando Brevo ejecuta y la red/pasarela falla).
const (
	LoseDrop   = "drop"       // cierra la conexión sin responder
	Lose502    = "502"        // responde 502 tras aplicar
	Lose500    = "500"        // responde 500 tras aplicar
	LoseHang   = "hang"       // aplica y tarda 2 s en responder (para probar tiempos agotados)
	LoseNoID   = "no-id"      // 201 con cuerpo sin id
	LoseGarble = "garbled"    // 201 con cuerpo no JSON
	LoseBody   = "short-body" // 201 con Content-Length mayor que el cuerpo (lectura truncada)
)

// SetLose configura la pérdida de respuesta para POST o PUT ("" la quita).
func (s *Store) SetLose(method, mode string) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if s.lose == nil {
		s.lose = map[string]string{}
	}
	if mode == "" {
		delete(s.lose, method)
		return
	}
	s.lose[method] = mode
}

// SetFail fuerza un código HTTP para: GET, LIST, POST o PUT (0 lo quita).
func (s *Store) SetFail(op string, status int) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	s.fail[op] = status
}

func (s *Store) SetBadList(v bool) { s.f.mu.Lock(); defer s.f.mu.Unlock(); s.badList = v }

func (s *Store) Calls() []Call {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	return append([]Call(nil), s.calls...)
}

func (s *Store) CallsOf(method string) []Call {
	var out []Call
	for _, c := range s.Calls() {
		if c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

func (s *Store) Writes() int { return len(s.CallsOf("POST")) + len(s.CallsOf("PUT")) }

func (s *Store) Tpl(id int) Tpl {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	return *s.tpls[id]
}

func (s *Store) PutKeys() []string {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	return append([]string(nil), s.putKeys...)
}

// ---- servidor ----

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c := Call{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("api-key"), r.Header.Get("accept"), r.Header.Get("content-type"), body}
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.stores[c.APIKey]
	if s == nil {
		f.unknown = append(f.unknown, c)
		http.Error(w, `{"message":"Key not found"}`, 401)
		return
	}
	s.calls = append(s.calls, c)
	if mode := s.lose[r.Method]; mode != "" && (r.Method == "POST" || r.Method == "PUT") {
		rec := httptest.NewRecorder()
		s.serve(rec, r, body) // se APLICA
		switch mode {
		case LoseDrop:
			if hj, ok := w.(http.Hijacker); ok {
				if c, _, err := hj.Hijack(); err == nil {
					c.Close()
				}
			}
		case Lose502:
			http.Error(w, "bad gateway", 502)
		case Lose500:
			http.Error(w, "internal error", 500)
		case LoseHang:
			time.Sleep(2 * time.Second)
			http.Error(w, "gateway timeout", 504)
		case LoseNoID:
			w.WriteHeader(201)
			fmt.Fprint(w, `{}`)
		case LoseGarble:
			w.WriteHeader(201)
			fmt.Fprint(w, `no-es-json`)
		case LoseBody:
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(201)
			fmt.Fprint(w, `{"id":`)
			if hj, ok := w.(http.Hijacker); ok {
				_ = hj
			}
		}
		return
	}
	s.serve(w, r, body)
}

func (s *Store) serve(w http.ResponseWriter, r *http.Request, body []byte) {
	rest := strings.TrimPrefix(r.URL.Path, "/v3/smtp/templates")
	key := r.Method
	if r.Method == "GET" && rest == "" {
		key = "LIST"
	}
	if st := s.fail[key]; st != 0 {
		http.Error(w, "upstream error con "+s.Key, st)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case rest == "" && r.Method == "GET":
		if s.badList {
			fmt.Fprint(w, "esto no es json")
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		ids := []int{}
		for id := range s.tpls {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		list := []map[string]any{}
		for i := offset; i < len(ids) && i < offset+limit; i++ {
			t := s.tpls[ids[i]]
			list = append(list, map[string]any{"id": t.ID, "name": t.Name, "subject": t.Subject, "isActive": t.Active, "htmlContent": t.HTML, "sender": t.Sender})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"count": len(ids), "templates": list})
	case rest == "" && r.Method == "POST":
		var in struct {
			Name     string `json:"templateName"`
			Subject  string `json:"subject"`
			Sender   json.RawMessage
			HTML     string `json:"htmlContent"`
			IsActive bool   `json:"isActive"`
		}
		if err := json.Unmarshal(body, &in); err != nil {
			http.Error(w, "bad", 400)
			return
		}
		id := s.next
		s.next++
		s.tpls[id] = &Tpl{ID: id, Name: in.Name, Subject: in.Subject, Active: in.IsActive, HTML: in.HTML, Sender: in.Sender}
		w.WriteHeader(201)
		fmt.Fprintf(w, `{"id":%d}`, id)
	case strings.HasPrefix(rest, "/"):
		id, _ := strconv.Atoi(rest[1:])
		t := s.tpls[id]
		if t == nil {
			http.Error(w, `{"message":"not found"}`, 404)
			return
		}
		switch r.Method {
		case "GET":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": t.ID, "name": t.Name, "subject": t.Subject, "isActive": t.Active, "htmlContent": t.HTML, "modifiedAt": "2026-01-01T00:00:00Z", "sender": t.Sender})
		case "PUT":
			var m map[string]json.RawMessage
			_ = json.Unmarshal(body, &m)
			s.putKeys = s.putKeys[:0]
			for k := range m {
				s.putKeys = append(s.putKeys, k)
			}
			sort.Strings(s.putKeys)
			var h string
			_ = json.Unmarshal(m["htmlContent"], &h)
			t.HTML = h
			w.WriteHeader(204)
		default:
			http.Error(w, "method", 405)
		}
	default:
		http.Error(w, "nf", 404)
	}
}

// SetHTML cambia el HTML remoto de una plantilla (simula una edición ajena).
func (s *Store) SetHTML(id int, html string) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	s.tpls[id].HTML = html
}

// SetActive cambia el estado activo remoto de una plantilla.
func (s *Store) SetActive(id int, active bool) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	s.tpls[id].Active = active
}
