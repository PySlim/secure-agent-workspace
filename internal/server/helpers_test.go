package server

import (
	"bytes"
	"net/http"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"example.com/secure-executor/internal/auth"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// injectCred simula el resultado de SO_PEERCRED para pruebas con httptest sobre TCP.
// La autorización real se ejerce igual; la obtención de credenciales por el kernel se
// prueba aparte con sockets Unix reales (peer_test.go / run_test.go).
func injectCred(h http.Handler, c auth.Cred) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(auth.WithPeer(r.Context(), c, nil)))
	})
}

func mustPolicy(t testing.TB, js string) *auth.Policy {
	t.Helper()
	p, err := auth.Parse([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)} }

func (c *clock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }

// newReq hace una petición con cabeceras arbitrarias y devuelve solo el código.
func newReq(t *testing.T, base, method, path, body string, hdr map[string]string) int {
	t.Helper()
	req, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

type syscallStat = syscall.Stat_t

func statGID(t *testing.T, p string, st *syscallStat) int {
	t.Helper()
	if err := syscall.Stat(p, st); err != nil {
		t.Fatal(err)
	}
	return int(st.Gid)
}
