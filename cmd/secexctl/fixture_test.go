package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fx es un sistema de archivos de ensayo (raíz aislada) con un «sistema» simulado:
// groupadd/useradd/usermod/systemctl modifican archivos de la raíz o registran llamadas.
// NUNCA toca el sistema real.
type fx struct {
	t           *testing.T
	root, src   string
	mu          sync.Mutex
	calls       []string
	active      bool
	enabled     bool
	healthFail  bool
	gpasswdFail bool
	nssExtra    map[string][]int // GID «de NSS» que NO figuran en /etc/group
	onGpasswd   func()
	srv         *http.Server
	ln          net.Listener
	clock       time.Time
}

func elfBytes(machine uint16) []byte {
	b := make([]byte, 64)
	copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	le := binary.LittleEndian
	le.PutUint16(b[16:], 2) // ET_EXEC
	le.PutUint16(b[18:], machine)
	le.PutUint32(b[20:], 1)
	le.PutUint16(b[52:], 64) // ehsize
	le.PutUint16(b[54:], 56) // phentsize
	le.PutUint16(b[58:], 64) // shentsize
	return append(b, []byte("secure-executor-test-binary")...)
}

func hostMachine() uint16 {
	if runtime.GOARCH == "arm64" {
		return 0xb7
	}
	return 0x3e
}

func newFx(t *testing.T, osrel string) *fx {
	t.Helper()
	root, err := os.MkdirTemp("", "sx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	f := &fx{t: t, root: root, src: filepath.Join(root, "build-src"), clock: time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)}
	if osrel == "" {
		osrel = "ID=ubuntu\nVERSION_ID=\"24.04\"\n"
	}
	f.write("/etc/os-release", osrel, 0644)
	f.write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nslim:x:1000:1000:slim:/home/operator:/bin/zsh\nnobody:x:65534:65534:nobody:/:/usr/sbin/nologin\nbrevo-svc:x:954:954::/home/brevo-svc:/usr/bin/nologin\n", 0644)
	f.write("/etc/group", "root:x:0:\nwheel:x:998:slim\ndocker:x:957:slim\nslim:x:1000:\nbrevo-svc:x:954:\n", 0644)
	f.write("/usr/sbin/nologin", "", 0755)
	_ = os.MkdirAll(f.p("/proc"), 0755)
	f.write("/home/operator/.keep", "", 0600)
	_ = os.Chmod(filepath.Join(root, "home/slim"), 0700)
	for _, n := range []string{"secure-executor", "secure-exec", "secure-exec-admin"} {
		f.writeBytes(filepath.Join(f.src, n), append(elfBytes(hostMachine()), v2Marker...), 0755) // binarios «v0.3»: entienden política v2
	}
	return f
}

func (f *fx) p(sys string) string { return filepath.Join(f.root, sys) }

func (f *fx) write(sys, content string, mode os.FileMode) {
	f.writeBytes(f.p(sys), []byte(content), mode)
}

func (f *fx) writeBytes(abs string, b []byte, mode os.FileMode) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(abs), 0755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(abs, b, mode); err != nil {
		f.t.Fatal(err)
	}
	_ = os.Chmod(abs, mode)
}

func (f *fx) read(sys string) string {
	b, err := os.ReadFile(f.p(sys))
	if err != nil {
		f.t.Fatalf("%s: %v", sys, err)
	}
	return string(b)
}

func (f *fx) has(sys string) bool { _, err := os.Lstat(f.p(sys)); return err == nil }

func (f *fx) mode(sys string) os.FileMode {
	fi, err := os.Lstat(f.p(sys))
	if err != nil {
		f.t.Fatalf("%s: %v", sys, err)
	}
	return fi.Mode().Perm()
}

func (f *fx) called(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fx) nextGID() int {
	max := 999
	for _, ln := range strings.Split(f.read("/etc/group"), "\n") {
		if p := strings.Split(ln, ":"); len(p) > 2 {
			if g, _ := strconv.Atoi(p[2]); g > max && g < 60000 {
				max = g
			}
		}
	}
	return max + 1
}

func (f *fx) appendFile(sys, line string) {
	b := f.read(sys)
	f.write(sys, b+line+"\n", 0644)
}

func (f *fx) stopHealth() {
	if f.srv != nil {
		f.srv.Close()
		f.srv, f.ln = nil, nil
	}
}

func (f *fx) startHealth() {
	f.stopHealth()
	if f.healthFail {
		return
	}
	sock := f.p(agentSocket)
	_ = os.MkdirAll(filepath.Dir(sock), 0755)
	_ = os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		f.t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"status":"ok"}`) })
	_ = os.Chmod(sock, 0660)
	_ = os.Chmod(filepath.Dir(sock), 0750)
	f.write("/run/secure-executor-admin/admin.sock", "", 0660)
	_ = os.Chmod(f.p("/run/secure-executor-admin"), 0750)
	f.srv = &http.Server{Handler: mux}
	f.ln = ln
	go f.srv.Serve(ln)
	f.t.Cleanup(f.stopHealth)
}

// run simula las órdenes del sistema.
func (f *fx) run(name string, args ...string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	f.mu.Unlock()
	switch name {
	case "groupadd":
		g := args[len(args)-1]
		f.appendFile("/etc/group", fmt.Sprintf("%s:x:%d:", g, f.nextGID()))
	case "useradd":
		var gid string
		var groups []string
		userGroup := false
		for i := 0; i < len(args); i++ {
			switch args[i] {
			case "--gid":
				gid = args[i+1]
			case "--groups":
				groups = strings.Split(args[i+1], ",")
			case "--user-group":
				userGroup = true
			}
		}
		u := args[len(args)-1]
		if userGroup {
			f.appendFile("/etc/group", fmt.Sprintf("%s:x:%d:", u, f.nextGID()))
			gid = u
		}
		gnum := ""
		for _, ln := range strings.Split(f.read("/etc/group"), "\n") {
			if p := strings.Split(ln, ":"); len(p) > 2 && p[0] == gid {
				gnum = p[2]
			}
		}
		uid := 1001
		for _, ln := range strings.Split(f.read("/etc/passwd"), "\n") {
			if p := strings.Split(ln, ":"); len(p) > 2 {
				if x, _ := strconv.Atoi(p[2]); x >= uid && x < 60000 {
					uid = x + 1
				}
			}
		}
		home, shell := "/nonexistent", "/bin/sh"
		for i := 0; i < len(args); i++ {
			if args[i] == "--home-dir" {
				home = args[i+1]
			}
			if args[i] == "--shell" {
				shell = args[i+1]
			}
		}
		f.appendFile("/etc/passwd", fmt.Sprintf("%s:x:%d:%s::%s:%s", u, uid, gnum, home, shell))
		for _, g := range groups {
			f.addMember(g, u)
		}
		for _, a := range args {
			if a == "--create-home" {
				_ = os.MkdirAll(f.p(home), 0755) // useradd crea el home con 0755 por defecto en algunas distros
			}
		}
	case "usermod":
		f.addMember(args[len(args)-2], args[len(args)-1])
	case "gpasswd":
		if f.gpasswdFail {
			return "gpasswd: fallo simulado", fmt.Errorf("exit status 1")
		}
		f.delMember(args[len(args)-1], args[len(args)-2])
		if f.onGpasswd != nil {
			f.onGpasswd()
		}
	case "systemctl":
		switch args[0] {
		case "--version":
			return "systemd 255 (255.4-1ubuntu8)\n+PAM", nil
		case "is-active":
			if f.active {
				return "active", nil
			}
			return "inactive", fmt.Errorf("inactive")
		case "is-enabled":
			if f.enabled {
				return "enabled", nil
			}
			return "disabled", fmt.Errorf("disabled")
		case "start", "restart":
			f.active = true
			f.startHealth()
		case "stop":
			f.active = false
			f.stopHealth()
		case "enable":
			f.enabled = true
		case "disable":
			f.enabled = false
		}
	}
	return "", nil
}

func (f *fx) delMember(group, user string) {
	lines := strings.Split(f.read("/etc/group"), "\n")
	for i, ln := range lines {
		p := strings.Split(ln, ":")
		if len(p) == 4 && p[0] == group {
			var keep []string
			for _, m := range strings.Split(p[3], ",") {
				if m != "" && m != user {
					keep = append(keep, m)
				}
			}
			p[3] = strings.Join(keep, ",")
			lines[i] = strings.Join(p, ":")
		}
	}
	f.write("/etc/group", strings.Join(lines, "\n"), 0644)
}

func (f *fx) addMember(group, user string) {
	lines := strings.Split(f.read("/etc/group"), "\n")
	for i, ln := range lines {
		p := strings.Split(ln, ":")
		if len(p) == 4 && p[0] == group {
			if p[3] == "" {
				p[3] = user
			} else {
				p[3] += "," + user
			}
			lines[i] = strings.Join(p, ":")
		}
	}
	f.write("/etc/group", strings.Join(lines, "\n"), 0644)
}

// ctl ejecuta secexctl contra la raíz de ensayo.
func (f *fx) ctl(args ...string) (string, error) {
	f.t.Helper()
	var out, errb bytes.Buffer
	full := append([]string{"--root", f.root}, args...)
	code := run(full, &out, &errb, strings.NewReader(""), func(e *Env) {
		e.Run = f.run
		e.NoSystemd = false
		e.NoChown = true
		e.ProcRoot = f.p("/proc")
		e.NSSGroups = f.nss
		e.HealthTO = 1500 * time.Millisecond
		e.Now = func() time.Time { f.clock = f.clock.Add(time.Second); return f.clock }
		if v := os.Getenv("SECEXCTL_TEST_FAIL"); v != "" {
			e.Fail = v
		}
	})
	s := out.String() + errb.String()
	if code != 0 {
		return s, fmt.Errorf("código %d: %s", code, strings.TrimSpace(errb.String()))
	}
	return s, nil
}

func (f *fx) ctlFail(point string, args ...string) (string, error) {
	f.t.Helper()
	f.t.Setenv("SECEXCTL_TEST_FAIL", point)
	defer os.Unsetenv("SECEXCTL_TEST_FAIL")
	return f.ctl(args...)
}

// key escribe una API Key ficticia en un archivo temporal y devuelve su ruta.
func (f *fx) key(name string) string {
	p := filepath.Join(f.root, "keys", name)
	f.writeBytes(p, []byte("xkeysib-FAKE-"+name+"-0000000000000000\n"), 0600)
	return p
}

// v01 instala el diseño de v0.1: binarios, unidad, drop-in y credencial única.
func (f *fx) v01() {
	f.write("/usr/local/bin/secure-exec", "v0.1-cli", 0755)
	f.write("/usr/local/libexec/secure-executor", "v0.1-exec", 0755)
	f.write("/etc/systemd/system/secure-executor.service", "[Unit]\nDescription=v0.1\n[Service]\nUser=brevo-svc\nGroup=secure-exec\nExecStart=/usr/local/libexec/secure-executor\n", 0644)
	f.write("/etc/systemd/system/secure-executor.service.d/override.conf", "[Service]\nLoadCredential=brevo_api_key:/etc/secure-executor/brevo-api-key\n", 0644)
	f.write("/etc/secure-executor/brevo-api-key", "xkeysib-FAKE-v01-0000000000000000000\n", 0400)
	f.appendFile("/etc/group", "secure-exec:x:953:slim")
	f.active, f.enabled = true, true
	f.startHealth()
}

// state devuelve instantánea de lo que el instalador gestiona (excluye respaldos e identidades).
func (f *fx) state() map[string]fileSnap {
	f.t.Helper()
	out := map[string]fileSnap{}
	for _, d := range []string{"/etc/secure-executor", "/etc/systemd", "/usr/local"} {
		if _, err := os.Lstat(f.p(d)); err != nil {
			continue
		}
		s, err := treeSnapshot(f.p(d))
		if err != nil {
			f.t.Fatal(err)
		}
		for k, v := range s {
			out[d+"/"+k] = v
		}
	}
	return out
}

func diffState(a, b map[string]fileSnap) []string {
	var d []string
	for _, k := range sortedKeys(a) {
		if bv, ok := b[k]; !ok {
			d = append(d, "desaparece "+k)
		} else if bv != a[k] {
			d = append(d, "cambia "+k)
		}
	}
	for _, k := range sortedKeys(b) {
		if _, ok := a[k]; !ok {
			d = append(d, "aparece "+k)
		}
	}
	sort.Strings(d)
	return d
}

// nss simula «id -G»: los GID del archivo de grupos (primario + suplementarios) más los «extra» de NSS.
func (f *fx) nss(user string) ([]int, error) {
	e := newEnv(os.Stdout)
	e.Root = f.root
	var out []int
	for _, g := range e.groupsOf(user) {
		if gid, ok := gidOf(e, g); ok {
			out = append(out, gid)
		}
	}
	return append(out, f.nssExtra[user]...), nil
}

// addProc crea un proceso simulado en el /proc de la raíz de ensayo.
func (f *fx) addProc(pid int, name string, uid int, groups ...int) {
	var gs []string
	for _, g := range groups {
		gs = append(gs, strconv.Itoa(g))
	}
	st := fmt.Sprintf("Name:\t%s\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nGroups:\t%s\n", name, uid, uid, uid, uid, uid, uid, uid, uid, strings.Join(gs, " "))
	f.write(fmt.Sprintf("/proc/%d/status", pid), st, 0644)
}

func (f *fx) delProc(pid int) { _ = os.RemoveAll(f.p(fmt.Sprintf("/proc/%d", pid))) }

// addOp escribe un registro de operación del almacén de v0.2.
func (f *fx) addOp(id, state string, expires time.Time, reconciled bool) {
	rec := fmt.Sprintf(`{"id":%q,"state":%q,"expires_at":%q`, id, state, expires.UTC().Format(time.RFC3339))
	if reconciled {
		rec += `,"reconciliation":{"resolution":"applied","verification":"remote-verified","evidence":"x","evidence_sha256":"y"}`
	}
	f.write("/var/lib/secure-executor/operations/"+id+".json", rec+"}", 0600)
}

func (f *fx) groupHas(user, group string) bool {
	e := newEnv(os.Stdout)
	e.Root = f.root
	return contains(e.groupsOf(user), group)
}
