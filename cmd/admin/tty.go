package main

// Mitigación de H-3 (terminal compartido). Si el agente se lanzó desde la misma sesión o
// terminal del operador (p. ej. `sudo -u agente claude`), comparte el terminal de control y
// podría inyectar teclas o leer lo que se escribe. Antes de pedir una confirmación, la CLI
// comprueba que ningún proceso de OTRA identidad (distinta de root y del propio operador)
// tenga ese terminal como terminal de control o en sus descriptores 0-2, y que el terminal
// pertenezca al operador o a root. Es una defensa en profundidad: no demuestra presencia
// humana, y la barrera sigue siendo la identidad del SO (SO_PEERCRED + política).

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// procRoot y uidOfPID son variables para pruebas.
var (
	procRoot = "/proc"
	uidOfPID = func(path string) (uint32, bool) {
		fi, err := os.Stat(path)
		if err != nil {
			return 0, false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, false
		}
		return st.Uid, true
	}
	// ttyInfo devuelve (tty_nr del terminal, ruta, propietario) del archivo dado.
	ttyInfo = func(f *os.File) (uint64, string, uint32, error) {
		var st syscall.Stat_t
		if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
			return 0, "", 0, err
		}
		path, _ := os.Readlink(fmt.Sprintf("%s/self/fd/%d", procRoot, f.Fd()))
		return ttyNr(st.Rdev), path, st.Uid, nil
	}
)

// ttyNr convierte un dev_t de espacio de usuario a la codificación de /proc/PID/stat.
func ttyNr(rdev uint64) uint64 {
	major := ((rdev >> 8) & 0xfff) | ((rdev >> 32) &^ 0xfff)
	minor := (rdev & 0xff) | ((rdev >> 12) &^ 0xff)
	return (minor & 0xff) | (major << 8) | ((minor &^ 0xff) << 12)
}

// statTTYNr extrae tty_nr (5.º campo tras el nombre) de /proc/PID/stat.
func statTTYNr(b []byte) (uint64, bool) {
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 5 {
		return 0, false
	}
	v, err := strconv.ParseInt(f[4], 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return uint64(v), true
}

// foreignOnTTY devuelve las identidades ajenas (UID) que comparten el terminal.
func foreignOnTTY(nr uint64, path string, allowed map[uint32]bool) []uint32 {
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	seen := map[uint32]bool{}
	var out []uint32
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		dir := filepath.Join(procRoot, e.Name())
		uid, ok := uidOfPID(dir)
		if !ok || allowed[uid] || seen[uid] {
			continue
		}
		shared := false
		if b, err := os.ReadFile(filepath.Join(dir, "stat")); err == nil {
			if n, ok := statTTYNr(b); ok && n == nr {
				shared = true
			}
		}
		if !shared && path != "" {
			for fd := 0; fd <= 2 && !shared; fd++ {
				if l, err := os.Readlink(filepath.Join(dir, "fd", strconv.Itoa(fd))); err == nil && l == path {
					shared = true
				}
			}
		}
		if shared {
			seen[uid] = true
			out = append(out, uid)
		}
	}
	return out
}

// checkTerminalIsolation exige un terminal que no comparta ninguna otra identidad.
func checkTerminalIsolation(f *os.File) error {
	nr, path, owner, err := ttyInfo(f)
	if err != nil {
		return fmt.Errorf("could not examine the terminal: %w", err)
	}
	me := uint32(os.Geteuid())
	if owner != 0 && owner != me {
		return fmt.Errorf("the terminal belongs to another identity (uid %d): use an administrative session of your own", owner)
	}
	allowed := map[uint32]bool{0: true, me: true, uint32(os.Getuid()): true}
	if others := foreignOnTTY(nr, path, allowed); len(others) > 0 {
		return fmt.Errorf("processes of another identity (uid %v) share the terminal: open a separate administrative session (ssh/console/window of its own) and do not launch the agent from it", others)
	}
	return nil
}
