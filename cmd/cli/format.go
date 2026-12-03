package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Salidas COMPACTAS (pocas líneas, sin HTML ni secretos) para que el agente consuma pocos tokens.
// Con --json se imprime la respuesta JSON tal cual la devuelve el servidor.

// clean elimina saltos de línea y caracteres de control (los datos remotos no son de confianza)
// y acota la longitud.
func clean(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		if n >= max {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func printAccounts(b []byte) {
	var r struct {
		Count    int `json:"count"`
		Accounts []struct {
			ID, Alias, Name, Status string
			Enabled                 bool
		} `json:"accounts"`
	}
	if json.Unmarshal(b, &r) != nil {
		fmt.Println(string(b))
		return
	}
	if len(r.Accounts) == 0 {
		fmt.Println("0 cuentas autorizadas para esta identidad")
		return
	}
	fmt.Printf("%d cuentas autorizadas (use --account ALIAS)\n", len(r.Accounts))
	for _, a := range r.Accounts {
		st := a.Status
		if !a.Enabled {
			st = "deshabilitada"
		}
		fmt.Printf("%s  %s  %s  %s\n", clean(a.Alias, 32), clean(a.ID, 40), clean(st, 30), clean(a.Name, 60))
	}
}

func printTemplates(alias string, b []byte) {
	var r struct {
		Count     int `json:"count"`
		Templates []struct {
			ID         int    `json:"id"`
			Name       string `json:"name"`
			Subject    string `json:"subject"`
			IsActive   bool   `json:"isActive"`
			ModifiedAt string `json:"modifiedAt"`
		} `json:"templates"`
	}
	if json.Unmarshal(b, &r) != nil {
		fmt.Println(string(b))
		return
	}
	fmt.Printf("cuenta=%s plantillas=%d\n", alias, r.Count)
	for _, t := range r.Templates {
		st := "inactiva"
		if t.IsActive {
			st = "ACTIVA"
		}
		line := fmt.Sprintf("%d  %s  %s", t.ID, st, clean(t.Name, 70))
		if t.Subject != "" {
			line += " · " + clean(t.Subject, 70)
		}
		if t.ModifiedAt != "" {
			line += "  (" + clean(t.ModifiedAt, 10) + ")"
		}
		fmt.Println(line)
	}
}

type opView struct {
	OpID              string `json:"opId"`
	State             string `json:"state"`
	Kind              string `json:"kind"`
	Account           string `json:"account"`
	TemplateID        int    `json:"templateId"`
	PayloadSHA256     string `json:"payloadSHA256"`
	HTMLBytes         int    `json:"htmlBytes"`
	ExpiresAt         string `json:"expiresAt"`
	ErrorCode         string `json:"errorCode"`
	ResultTemplateID  int    `json:"resultTemplateId"`
	ReconcileRequired bool   `json:"reconcileRequired"`
	Reconciliation    *struct {
		Resolution   string `json:"resolution"`
		Verification string `json:"verification"`
	} `json:"reconciliation"`
}

func (o opView) line() string {
	s := fmt.Sprintf("op=%s estado=%s cuenta=%s tipo=%s", o.OpID, o.State, clean(o.Account, 32), o.Kind)
	if o.TemplateID != 0 {
		s += fmt.Sprintf(" plantilla=%d", o.TemplateID)
	}
	if o.ResultTemplateID != 0 {
		s += fmt.Sprintf(" resultado=%d", o.ResultTemplateID)
	}
	if o.ErrorCode != "" {
		s += " error=" + clean(o.ErrorCode, 60)
	}
	s += " hash=" + short(o.PayloadSHA256)
	if o.State == "pending" && o.ExpiresAt != "" {
		s += " expira=" + clean(o.ExpiresAt, 25)
	}
	return s
}

// guidance: qué significa cada estado y qué NO debe asumirse.
func (o opView) guidance() string {
	switch o.State {
	case "pending":
		return "PENDIENTE: nada se ha escrito en Brevo. Espere la aprobación de un operador; no asuma que se ejecutó."
	case "executing":
		return "EN EJECUCIÓN: aún no hay resultado; vuelva a consultar. No reintente."
	case "executed":
		return "EJECUTADA y aprobada por un operador."
	case "indeterminate":
		if o.Reconciliation != nil {
			return "INDETERMINADA, ya conciliada por un operador (" + clean(o.Reconciliation.Resolution, 20) + ", " + clean(o.Reconciliation.Verification, 20) + ")."
		}
		return "INDETERMINADA: Brevo pudo haber aplicado el cambio. NO reintente ni prepare otra igual; un operador debe comprobarla y conciliarla."
	case "failed":
		return "FALLÓ sin ejecutarse (fallo confirmado). Corrija la causa y prepare una operación nueva solo si el usuario lo pide."
	case "stale":
		return "OBSOLETA: la plantilla cambió en Brevo tras preparar. Descárguela de nuevo y prepare otra solo si el usuario lo pide."
	case "expired", "canceled", "rejected":
		return strings.ToUpper(o.State[:1]) + o.State[1:] + ": no se ejecutó."
	case "tampered":
		return "ALTERADA: se detectó una modificación del registro; no se ejecutó. Avise a un operador."
	}
	return ""
}

func printOperations(b []byte) {
	var r struct {
		Operations []opView `json:"operations"`
	}
	if json.Unmarshal(b, &r) != nil {
		fmt.Println(string(b))
		return
	}
	fmt.Printf("%d operaciones propias\n", len(r.Operations))
	for _, o := range r.Operations {
		fmt.Println(o.line())
	}
}

func printOperation(b []byte) {
	var o opView
	if json.Unmarshal(b, &o) != nil || o.OpID == "" {
		fmt.Println(string(b))
		return
	}
	fmt.Println(o.line())
	if g := o.guidance(); g != "" {
		fmt.Println(g)
	}
}
