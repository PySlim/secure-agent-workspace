// Package brevo es el cliente HTTP mínimo de la API de plantillas transaccionales.
package brevo

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// DefaultBaseURL solo se cambia desde código (pruebas); nunca desde configuración
// ni desde el cliente, para que una API Key no pueda dirigirse a otro destino.
const DefaultBaseURL = "https://api.brevo.com/v3/smtp/templates"

const maxResponse = 3 << 20

type Client struct {
	HTTP    *http.Client
	BaseURL string
}

func New() *Client {
	return &Client{HTTP: &http.Client{Timeout: 25 * time.Second}, BaseURL: DefaultBaseURL}
}

// HTTPError indica respuesta no 2xx de Brevo (sin cuerpo: puede contener datos del cliente).
type HTTPError struct{ Status int }

func (e *HTTPError) Error() string { return fmt.Sprintf("Brevo HTTP %d", e.Status) }

var ErrNoKey = errors.New("credencial no disponible")

// UncertainError indica que la petición pudo llegar a Brevo y APLICARSE aunque no se obtuvo
// una respuesta utilizable (error de transporte, tiempo agotado, cuerpo ilegible). Nunca
// debe interpretarse como «no se ejecutó». No contiene URL, claves ni contenido.
type UncertainError struct {
	Status int    // estado HTTP recibido (0 si no hubo respuesta)
	Reason string // "transport" | "read_body"
}

func (e *UncertainError) Error() string {
	return "resultado incierto: la petición pudo haberse aplicado en Brevo (" + e.Reason + ")"
}

// Do ejecuta la petición con la API Key indicada. key vacío → ErrNoKey sin red.
func (c *Client) Do(method, path, key string, payload any) ([]byte, int, error) {
	if key == "" {
		return nil, 0, ErrNoKey
	}
	var body io.Reader
	if payload != nil {
		b, e := json.Marshal(payload)
		if e != nil {
			return nil, 0, e
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, body)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("api-key", key)
	req.Header.Set("accept", "application/json")
	if payload != nil {
		req.Header.Set("content-type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil { // la petición pudo haberse enviado (y aplicado): resultado incierto
		return nil, 0, &UncertainError{Reason: "transport"}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil { // Brevo respondió, pero no se pudo leer: el efecto remoto es desconocido
		return nil, resp.StatusCode, &UncertainError{Status: resp.StatusCode, Reason: "read_body"}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, &HTTPError{Status: resp.StatusCode}
	}
	return b, resp.StatusCode, nil
}
