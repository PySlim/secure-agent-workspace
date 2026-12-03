package main

import (
	"strings"
	"testing"
)

func TestListadoIndicaComoEscribeCadaConexion(t *testing.T) {
	raw := `{"connections":[
 {"alias":"pg-a","engine":"postgresql","project":"p","environment":"qa","enabled":true,"status":"available","mode":"read","operations":["pg.query"],"writes":"auto"},
 {"alias":"pg-b","engine":"postgresql","project":"p","environment":"qa","enabled":true,"status":"available","mode":"read","operations":["pg.query"],"writes":"approval"},
 {"alias":"pg-c","engine":"postgresql","project":"p","environment":"prod","enabled":true,"status":"available","mode":"read","operations":["pg.query"]}],"count":3}`
	out := capture(t, func() { printConnections([]byte(raw)) })
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 || !strings.HasSuffix(lines[1], "escritura=automática") || !strings.HasSuffix(lines[2], "escritura=con-aprobación") || strings.Contains(lines[3], "escritura") {
		t.Fatalf("%q", out)
	}
}

func TestCambioEjecutadoPorAprobacionAutomatica(t *testing.T) {
	raw := `{"opId":"0123456789abcdef0123456789abcdef","state":"executed","connection":"pg-a","kind":"update","resource":"public.t",
 "autoApproved":true,"requiresApproval":false,"executed":true,"evidence":{"rowsAffected":1,"durationMs":3},"message":"EJECUTADA por aprobación automática de la conexión"}`
	out := capture(t, func() { printChange([]byte(raw), true) })
	if !strings.Contains(out, "estado=executed") || !strings.Contains(out, "filas=1") || !strings.Contains(out, "aprobación=automática") || strings.Contains(out, "PENDIENTE") {
		t.Fatalf("%q", out)
	}
}
