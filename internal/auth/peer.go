// Package auth: identidad del solicitante obtenida del sistema operativo y política
// de autorización con denegación por defecto.
//
// LÍMITES (documentados, no ocultos): SO_PEERCRED identifica al PROCESO que hizo
// connect() (pid/uid/gid en ese instante). No demuestra que haya un humano delante y no
// distingue entre procesos del mismo UID: si el agente y el operador comparten UID, la
// separación NO existe. Un descriptor pasado a otro proceso conserva las credenciales
// originales. Por eso el modelo exige UIDs distintos para agente y aprobador.
package auth

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
)

// Cred son las credenciales del proceso conectado al socket Unix.
type Cred struct {
	PID int32
	UID uint32
	GID uint32
}

// PeerFunc obtiene las credenciales del extremo remoto de una conexión.
// En producción es PeerCred (SO_PEERCRED); las pruebas pueden inyectar otra.
type PeerFunc func(net.Conn) (Cred, error)

type ctxKey struct{}

type peerResult struct {
	cred Cred
	err  error
}

// WithPeer guarda en el contexto el resultado de obtener las credenciales.
func WithPeer(ctx context.Context, c Cred, err error) context.Context {
	return context.WithValue(ctx, ctxKey{}, peerResult{c, err})
}

// FromContext devuelve las credenciales verificadas por el servidor para esta conexión.
func FromContext(ctx context.Context) (Cred, bool) {
	v, ok := ctx.Value(ctxKey{}).(peerResult)
	if !ok || v.err != nil {
		return Cred{}, false
	}
	return v.cred, true
}

// LoginUID devuelve el loginuid de auditoría del kernel del proceso (quién inició
// sesión originalmente, p. ej. tras sudo). Es INFORMATIVO (carrera con reutilización
// de pid; puede no estar definido): nunca se usa para autorizar.
func LoginUID(pid int32) (uint32, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/loginuid")
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
	if err != nil || v == 4294967295 { // -1: sin definir
		return 0, false
	}
	return uint32(v), true
}
