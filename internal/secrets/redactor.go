// Package secrets contiene el depurador de secretos del núcleo: detecta y oculta credenciales
// en texto que podría llegar a la auditoría, a los registros o a una respuesta.
//
// Dos mecanismos, ambos independientes del conector:
//   - prefijos con forma de credencial (p. ej. «xkeysib-» de Brevo): se detectan SIEMPRE;
//   - valores literales realmente cargados por el servicio (se registran al leerlos).
//
// No almacena nada en disco y no registra los valores en ningún sitio: solo los compara.
package secrets

import (
	"strings"
	"sync"
)

// MinLiteral: los valores más cortos no se registran (producirían falsos positivos continuos).
const MinLiteral = 8

// Mask sustituye a un secreto en Scrub.
const Mask = "[redactado]"

type Redactor struct {
	mu       sync.RWMutex
	prefixes []string
	literals map[string]struct{}
}

// New crea un depurador con prefijos de credencial siempre vigilados.
func New(prefixes ...string) *Redactor {
	return &Redactor{prefixes: append([]string(nil), prefixes...), literals: map[string]struct{}{}}
}

// Default vigila las credenciales con forma conocida de los conectores existentes (Brevo).
func Default() *Redactor { return New("xkeysib-") }

// Add registra un valor secreto leído por el servicio. Valores demasiado cortos se ignoran.
func (r *Redactor) Add(secret string) {
	if r == nil || len(secret) < MinLiteral {
		return
	}
	r.mu.Lock()
	r.literals[secret] = struct{}{}
	r.mu.Unlock()
}

// Registered informa si el valor exacto está registrado como secreto literal.
func (r *Redactor) Registered(secret string) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.literals[secret]
	return ok
}

// Contains informa si alguno de los textos contiene un prefijo vigilado o un secreto registrado.
func (r *Redactor) Contains(texts ...string) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, s := range texts {
		if s == "" {
			continue
		}
		for _, p := range r.prefixes {
			if strings.Contains(s, p) {
				return true
			}
		}
		for l := range r.literals {
			if strings.Contains(s, l) {
				return true
			}
		}
	}
	return false
}

// Scrub devuelve el texto con los secretos registrados sustituidos por Mask. Si contiene un
// prefijo vigilado (credencial de forma conocida pero no registrada), se oculta desde el
// prefijo hasta el siguiente espacio o delimitador.
func (r *Redactor) Scrub(s string) string {
	if r == nil || s == "" {
		return s
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for l := range r.literals {
		s = strings.ReplaceAll(s, l, Mask)
	}
	for _, p := range r.prefixes {
		for {
			i := strings.Index(s, p)
			if i < 0 {
				break
			}
			j := i + len(p)
			for j < len(s) && !strings.ContainsRune(" \t\r\n\"'<>,;)]}", rune(s[j])) {
				j++
			}
			s = s[:i] + Mask + s[j:]
		}
	}
	return s
}
