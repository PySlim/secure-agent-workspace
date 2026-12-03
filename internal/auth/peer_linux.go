package auth

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

// PeerCred lee SO_PEERCRED del socket. Nunca usa datos enviados por el cliente.
func PeerCred(c net.Conn) (Cred, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return Cred{}, errors.New("la conexión no es un socket Unix")
	}
	sc, err := uc.SyscallConn()
	if err != nil {
		return Cred{}, err
	}
	var ucred *syscall.Ucred
	var gerr error
	if err = sc.Control(func(fd uintptr) {
		ucred, gerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return Cred{}, err
	}
	if gerr != nil {
		return Cred{}, fmt.Errorf("SO_PEERCRED: %w", gerr)
	}
	return Cred{PID: ucred.Pid, UID: ucred.Uid, GID: ucred.Gid}, nil
}
