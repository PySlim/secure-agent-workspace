package secrets

import (
	"strings"
	"testing"
)

func TestPrefijoSiempreVigilado(t *testing.T) {
	r := Default()
	if !r.Contains("hola xkeysib-ABC") || r.Contains("hola mundo", "") {
		t.Fatal("detección de prefijo")
	}
	if got := r.Scrub(`clave "xkeysib-ABCDEF123" fin`); got != `clave "`+Mask+`" fin` {
		t.Fatalf("%q", got)
	}
}

func TestLiteralesRegistrados(t *testing.T) {
	r := New()
	r.Add("corto")                  // < MinLiteral: se ignora
	r.Add("contraseña-muy-secreta") // se registra
	if r.Registered("corto") || !r.Registered("contraseña-muy-secreta") {
		t.Fatal("Registered")
	}
	if r.Contains("corto") {
		t.Fatal("un valor corto no debe vigilarse")
	}
	if !r.Contains("xx contraseña-muy-secreta yy") {
		t.Fatal("no detecta el literal")
	}
	if got := r.Scrub("a contraseña-muy-secreta b contraseña-muy-secreta"); strings.Contains(got, "secreta") || strings.Count(got, Mask) != 2 {
		t.Fatalf("%q", got)
	}
}

func TestNilSeguro(t *testing.T) {
	var r *Redactor
	r.Add("valor-largo-123")
	if r.Contains("x") || r.Scrub("x") != "x" {
		t.Fatal("el nil debe ser inocuo")
	}
}

func TestConcurrente(t *testing.T) {
	r := Default()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 500; i++ {
			r.Add("secreto-concurrente-12345")
		}
		close(done)
	}()
	for i := 0; i < 500; i++ {
		_ = r.Contains("abc")
		_ = r.Scrub("abc")
	}
	<-done
}
