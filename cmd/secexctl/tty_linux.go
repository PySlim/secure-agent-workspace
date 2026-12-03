package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unsafe"
)

// terminal es el canal interactivo del operador. El real es /dev/tty (nunca stdin, que puede venir de una tubería o de un
// archivo): contraseñas, rutas de material y confirmación se leen y se muestran SOLO ahí.
//
// LÍMITE (R1): exigir un TTY y una frase NO prueba que haya un humano delante. Un proceso con root puede abrir un pty y
// teclear la frase. Es fricción e integridad del contenido revisado, no una frontera de seguridad.
type terminal interface {
	Write(s string)
	ReadLine(prompt string) (string, error)
	ReadSecret(prompt string) (string, error)
	Close() error
}

var errInterrupted = errors.New("interrupted by the operator: nothing was changed")

const maxTTYLine = 4096

type ttyFile struct {
	f  *os.File
	rd *bufio.Reader
}

func tcget(fd uintptr) (*syscall.Termios, error) {
	var t syscall.Termios
	if _, _, en := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&t))); en != 0 {
		return nil, en
	}
	return &t, nil
}

func tcset(fd uintptr, t *syscall.Termios) error {
	if _, _, en := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(t))); en != 0 {
		return en
	}
	return nil
}

// openTTY abre la ruta indicada (por defecto /dev/tty) y exige que sea un terminal real.
func openTTY(path string) (terminal, error) {
	if path == "" {
		path = "/dev/tty"
	}
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, errors.New("an interactive terminal is required (there is no controlling terminal): run this command in your own terminal")
	}
	if _, err := tcget(f.Fd()); err != nil {
		f.Close()
		return nil, errors.New("an interactive terminal is required: the given path is not a terminal")
	}
	return &ttyFile{f: f, rd: bufio.NewReaderSize(f, maxTTYLine+2)}, nil
}

func (t *ttyFile) Write(s string) { _, _ = t.f.WriteString(s) }

func (t *ttyFile) Close() error { return t.f.Close() }

func (t *ttyFile) readLine() (string, error) {
	var sb strings.Builder
	for {
		b, err := t.rd.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return strings.TrimRight(sb.String(), "\r"), nil
		}
		if sb.Len() >= maxTTYLine {
			return "", errors.New("the line exceeds the allowed size")
		}
		sb.WriteByte(b)
	}
}

func (t *ttyFile) ReadLine(prompt string) (string, error) {
	t.Write(prompt)
	l, err := t.readLine()
	if err != nil {
		return "", fmt.Errorf("reading the terminal: %w", err)
	}
	return l, nil
}

// ReadSecret lee una línea con el eco desactivado. Ante una señal (Ctrl-C, cierre del terminal) restaura el terminal y falla.
func (t *ttyFile) ReadSecret(prompt string) (string, error) {
	old, err := tcget(t.f.Fd())
	if err != nil {
		return "", err
	}
	noEcho := *old
	noEcho.Lflag &^= syscall.ECHO | syscall.ECHONL
	if err := tcset(t.f.Fd(), &noEcho); err != nil {
		return "", err
	}
	restore := func() { _ = tcset(t.f.Fd(), old) }
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sig)
	type res struct {
		s   string
		err error
	}
	rc := make(chan res, 1)
	t.Write(prompt)
	go func() { s, e := t.readLine(); rc <- res{s, e} }()
	select {
	case r := <-rc:
		restore()
		t.Write("\n")
		if r.err != nil {
			return "", fmt.Errorf("reading the terminal: %w", r.err)
		}
		return r.s, nil
	case <-sig:
		restore()
		t.Write("\n")
		return "", errInterrupted
	}
}
