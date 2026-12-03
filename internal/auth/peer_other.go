//go:build !linux

package auth

import (
	"errors"
	"net"
)

// PeerCred solo existe en Linux (SO_PEERCRED): el ejecutor no se compila para otros sistemas; ws sí, y no lo usa.
func PeerCred(net.Conn) (Cred, error) {
	return Cred{}, errors.New("SO_PEERCRED solo está disponible en Linux")
}
