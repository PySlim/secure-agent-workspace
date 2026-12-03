package brevo

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestErroresIncertosNoSeConfundenConFalloConfirmado(t *testing.T) {
	cases := map[string]struct {
		h      http.HandlerFunc
		reason string
		http   int
	}{
		"conexión cerrada sin respuesta": {func(w http.ResponseWriter, r *http.Request) {
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
		}, "transport", 0},
		"tiempo agotado": {func(w http.ResponseWriter, r *http.Request) { time.Sleep(600 * time.Millisecond) }, "transport", 0},
		"cuerpo truncado tras 2xx": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "50")
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"id":`))
		}, "read_body", 201},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(c.h)
			defer srv.Close()
			cl := &Client{HTTP: &http.Client{Timeout: 300 * time.Millisecond}, BaseURL: srv.URL}
			_, _, err := cl.Do("POST", "", "xkeysib-FAKE-0001", map[string]string{"a": "b"})
			var ue *UncertainError
			if !errors.As(err, &ue) || ue.Reason != c.reason || ue.Status != c.http {
				t.Fatalf("%v", err)
			}
			var he *HTTPError
			if errors.As(err, &he) {
				t.Fatal("no debe parecer un HTTPError definitivo")
			}
			if strings.Contains(err.Error(), srv.URL) || strings.Contains(err.Error(), "xkeysib") {
				t.Fatalf("el error filtra datos: %v", err)
			}
		})
	}
	// sin clave: no se envía nada (fallo confirmado, no incierto)
	if _, _, err := (&Client{HTTP: http.DefaultClient, BaseURL: "http://127.0.0.1:1"}).Do("POST", "", "", nil); !errors.Is(err, ErrNoKey) {
		t.Fatalf("%v", err)
	}
	// 5xx llega como HTTPError (la clasificación a indeterminada la hace el servidor)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }))
	defer srv.Close()
	_, _, err := (&Client{HTTP: srv.Client(), BaseURL: srv.URL}).Do("POST", "", "xkeysib-FAKE-0001", nil)
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != 502 {
		t.Fatalf("%v", err)
	}
}
