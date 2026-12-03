package brevo

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewUsaURLDeProduccion(t *testing.T) {
	c := New()
	if c.BaseURL != "https://api.brevo.com/v3/smtp/templates" || c.HTTP == nil || c.HTTP.Timeout == 0 {
		t.Fatalf("%+v", c)
	}
}

func TestDoSinClaveNoUsaLaRed(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), BaseURL: srv.URL}
	if _, _, err := c.Do("GET", "", "", nil); !errors.Is(err, ErrNoKey) || called {
		t.Fatalf("err=%v called=%v", err, called)
	}
}

func TestDoCabecerasYErrorHTTPSinCuerpo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("api-key") != "xkeysib-fake" || r.Header.Get("accept") != "application/json" {
			t.Errorf("cabeceras: %v", r.Header)
		}
		http.Error(w, "datos del cliente en el cuerpo", 429)
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), BaseURL: srv.URL}
	_, st, err := c.Do("GET", "/1", "xkeysib-fake", nil)
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != 429 || st != 429 || strings.Contains(err.Error(), "datos del cliente") {
		t.Fatalf("st=%d err=%v", st, err)
	}
}

func TestDoErrorDeRedNoRevelaURLNiClave(t *testing.T) {
	c := &Client{HTTP: &http.Client{}, BaseURL: "http://127.0.0.1:1/clave-en-url"}
	_, _, err := c.Do("GET", "", "xkeysib-fake", nil)
	if err == nil || strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "xkeysib") {
		t.Fatalf("%v", err)
	}
}

func TestDoPayloadNoSerializable(t *testing.T) {
	c := &Client{HTTP: &http.Client{}, BaseURL: "http://127.0.0.1:1"}
	if _, _, err := c.Do("POST", "", "xkeysib-fake", make(chan int)); err == nil {
		t.Fatal("esperaba error de serialización")
	}
}
