package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"example.com/secure-executor/internal/brevotest"
)

func fakeProc(t *testing.T, procs map[int]struct {
	uid uint32
	tty int
	fd0 string
}) (uids map[string]uint32) {
	t.Helper()
	root := t.TempDir()
	uids = map[string]uint32{}
	for pid, p := range procs {
		d := filepath.Join(root, strconv.Itoa(pid))
		_ = os.MkdirAll(filepath.Join(d, "fd"), 0700)
		_ = os.WriteFile(filepath.Join(d, "stat"), []byte(strconv.Itoa(pid)+" (a b) S 1 2 3 "+strconv.Itoa(p.tty)+" 5 6\n"), 0600)
		if p.fd0 != "" {
			_ = os.Symlink(p.fd0, filepath.Join(d, "fd", "0"))
		}
		uids[d] = p.uid
	}
	oldRoot, oldUID := procRoot, uidOfPID
	procRoot = root
	uidOfPID = func(path string) (uint32, bool) { u, ok := uids[path]; return u, ok }
	t.Cleanup(func() { procRoot, uidOfPID = oldRoot, oldUID })
	return uids
}

type P = struct {
	uid uint32
	tty int
	fd0 string
}

func TestTTYNrCodificacion(t *testing.T) {
	// /dev/pts/3 = 136:3 → rdev de espacio de usuario (136<<8)|3
	if got := ttyNr(136<<8 | 3); got != 136<<8|3 {
		t.Fatalf("%d", got)
	}
	if n, ok := statTTYNr([]byte("12 (mi (proc)) S 1 2 3 34819 5")); !ok || n != 34819 {
		t.Fatalf("%d %v", n, ok)
	}
	if _, ok := statTTYNr([]byte("12 (x) S 1 2 3 0 5")); ok {
		t.Fatal("tty 0 = sin terminal")
	}
}

func TestTerminalCompartidoConOtraIdentidadSeDetecta(t *testing.T) {
	nr := uint64(136<<8 | 7)
	fakeProc(t, map[int]P{
		10: {uid: 0, tty: int(nr)},                  // sudo/root: permitido
		11: {uid: 1000, tty: int(nr)},               // el propio operador
		12: {uid: 2001, tty: int(nr)},               // AGENTE con el mismo terminal de control
		13: {uid: 2002, tty: 0, fd0: "/dev/pts/7"},  // otra identidad con el pty en stdin
		14: {uid: 2003, tty: 99, fd0: "/dev/pts/9"}, // otra identidad en otro terminal: irrelevante
	})
	got := foreignOnTTY(nr, "/dev/pts/7", map[uint32]bool{0: true, 1000: true})
	if len(got) != 2 {
		t.Fatalf("debía detectar 2001 y 2002: %v", got)
	}
	has := func(u uint32) bool {
		for _, x := range got {
			if x == u {
				return true
			}
		}
		return false
	}
	if !has(2001) || !has(2002) || has(2003) {
		t.Fatalf("%v", got)
	}
}

func TestTerminalLimpioNoSeRechaza(t *testing.T) {
	nr := uint64(136<<8 | 7)
	fakeProc(t, map[int]P{10: {uid: 0, tty: int(nr)}, 11: {uid: 1000, tty: int(nr)}, 14: {uid: 2003, tty: 99}})
	if got := foreignOnTTY(nr, "/dev/pts/7", map[uint32]bool{0: true, 1000: true}); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestCheckTerminalIsolationRechazaPropietarioAjeno(t *testing.T) {
	old := ttyInfo
	defer func() { ttyInfo = old }()
	ttyInfo = func(*os.File) (uint64, string, uint32, error) { return 1, "/dev/pts/1", 2001, nil }
	err := checkTerminalIsolation(os.Stdin)
	if err == nil || !strings.Contains(err.Error(), "another identity") {
		t.Fatalf("%v", err)
	}
}

func TestAprobarYConciliarSeNiegansiElTerminalEsCompartido(t *testing.T) {
	r := start(t, newDir(t), approverUID)
	id, h := r.prepare(t, createBody())
	t.Setenv("SECEX_TTY_SHARED", "1")
	_, e, c := runAdmin(t, r.adminSock, true, "approve "+h[:12]+"\n", "operations", "approve", id)
	if c != 3 || !strings.Contains(e, "refused") || !strings.Contains(e, "another identity") || r.A.Writes() != 0 {
		t.Fatalf("%d %q escrituras=%d", c, e, r.A.Writes())
	}
	_, e, c = runAdmin(t, r.adminSock, true, "x\n", "operations", "reconcile", id, "--not-applied", "--evidence", "revisado en el panel de Brevo")
	if c != 3 || !strings.Contains(e, "refused") {
		t.Fatalf("%d %q", c, e)
	}
}

func TestConciliarUnaOperacionIndeterminada(t *testing.T) {
	r := start(t, newDir(t), approverUID)
	id, h := r.prepare(t, createBody())
	r.A.SetLose("POST", brevotest.Lose502)
	out, e, c := runAdmin(t, r.adminSock, true, "approve "+h[:12]+"\n", "operations", "approve", id)
	if c == 0 || !strings.Contains(out, "indeterminate") || r.A.Writes() != 1 {
		t.Fatalf("%d %q %q escrituras=%d", c, out, e, r.A.Writes())
	}
	r.A.SetLose("POST", "")
	out, _, _ = runAdmin(t, r.adminSock, false, "", "operations", "show", id)
	for _, w := range []string{"INDETERMINATE", "Brevo HTTP     : 502", "«Nueva»"} {
		if !strings.Contains(out, w) {
			t.Fatalf("falta %q en:\n%s", w, out)
		}
	}
	if strings.Contains(out, "SECRETO-REVISADO") {
		t.Fatal("sin contenido")
	}
	// sin terminal, sin frase o con indicaciones contradictorias: no concilia
	if _, _, c = runAdmin(t, r.adminSock, false, "", "operations", "reconcile", id, "--applied", "--evidence", "revisado en el panel de Brevo"); c != 3 {
		t.Fatalf("sin tty: %d", c)
	}
	if _, _, c = runAdmin(t, r.adminSock, true, "", "operations", "reconcile", id, "--applied", "--not-applied", "--evidence", "revisado en el panel de Brevo"); c != 2 {
		t.Fatalf("contradictorio: %d", c)
	}
	if _, _, c = runAdmin(t, r.adminSock, true, "reconcile wrong\n", "operations", "reconcile", id, "--applied", "--evidence", "revisado en el panel de Brevo"); c != 1 {
		t.Fatalf("frase incorrecta: %d", c)
	}
	out, _, _ = runAdmin(t, r.adminSock, false, "", "operations", "show", id)
	if strings.Contains(out, "Reconciliation") {
		t.Fatal("no debía conciliarse")
	}
	// con la frase correcta, concilia (y el servidor lo registra)
	out, e, c = runAdmin(t, r.adminSock, true, "reconcile "+id[:8]+" applied\n", "operations", "reconcile", id, "--applied", "--template-id", "1", "--evidence", "revisado en el panel de Brevo")
	if c != 0 || !strings.Contains(out, `"reconcileRequired":false`) {
		t.Fatalf("%d %q %q", c, out, e)
	}
	out, _, _ = runAdmin(t, r.adminSock, false, "", "operations", "show", id)
	if !strings.Contains(out, "Reconciliation : applied") {
		t.Fatal(out)
	}
	// ya conciliada: no se vuelve a conciliar
	if _, _, c = runAdmin(t, r.adminSock, true, "reconcile "+id[:8]+" applied\n", "operations", "reconcile", id, "--applied", "--evidence", "revisado en el panel de Brevo"); c != 1 {
		t.Fatalf("doble: %d", c)
	}
}
