package server

import (
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"example.com/secure-executor/internal/brevotest"
)

// H-2: el directorio del socket administrativo se establece y verifica de forma explícita;
// si no se puede, el canal NO se abre (denegación, no degradación).

// otroGrupo devuelve un grupo suplementario REAL del usuario de prueba distinto del primario.
func otroGrupo(t *testing.T) (name string, gid int) {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	gids, _ := u.GroupIds()
	for _, g := range gids {
		if g != strconv.Itoa(os.Getgid()) {
			if gr, err := user.LookupGroupId(g); err == nil {
				n, _ := strconv.Atoi(g)
				return gr.Name, n
			}
		}
	}
	t.Skip("el usuario de prueba no tiene grupos suplementarios")
	return "", 0
}

func fakeAgentSock(t *testing.T) string {
	t.Helper()
	d := shortDir(t)
	p := filepath.Join(d, "e.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return p
}

func statOf(t *testing.T, p string) (os.FileMode, int, int) {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return fi.Mode().Perm(), int(st.Uid), int(st.Gid)
}

func TestDirectorioAdministrativoSeEstableceYVerifica(t *testing.T) {
	_, gid := otroGrupo(t)
	agent := fakeAgentSock(t)
	// el directorio nace con el grupo primario y permisivo (como RuntimeDirectory= del ejemplo
	// original: grupo del servicio/agente y 0777 por descuido)
	dir := filepath.Join(shortDir(t), "adm")
	if err := os.Mkdir(dir, 0777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0777)
	if err := secureAdminDir(agent, filepath.Join(dir, "admin.sock"), gid, false); err != nil {
		t.Fatal(err)
	}
	mode, uid, g := statOf(t, dir)
	if mode != 0750 || g != gid || uid != os.Geteuid() {
		t.Fatalf("modo %o, %d:%d (quería 0750 grupo %d)", mode, uid, g, gid)
	}
	// «otros» no tienen ningún permiso sobre el directorio
	if mode&0007 != 0 {
		t.Fatal("otros pueden atravesar")
	}
}

func TestDirectorioAdministrativoSinGrupoEsSoloDelServicio(t *testing.T) {
	agent := fakeAgentSock(t)
	dir := filepath.Join(shortDir(t), "adm")
	if err := secureAdminDir(agent, filepath.Join(dir, "admin.sock"), -1, false); err != nil { // lo crea
		t.Fatal(err)
	}
	if mode, _, _ := statOf(t, dir); mode != 0700 {
		t.Fatalf("modo %o", mode)
	}
}

func TestDirectorioAdministrativoInsegurosSeDeniegan(t *testing.T) {
	_, gid := otroGrupo(t)
	agent := fakeAgentSock(t)
	base := shortDir(t)
	casos := map[string]func() string{
		"mismo directorio que el socket del agente": func() string { return filepath.Join(filepath.Dir(agent), "admin.sock") },
		"directorio compartido del sistema":         func() string { return "/tmp/admin.sock" },
		"/run":                                      func() string { return "/run/admin.sock" },
		"enlace simbólico": func() string {
			real := filepath.Join(base, "real")
			_ = os.Mkdir(real, 0700)
			ln := filepath.Join(base, "ln")
			_ = os.Symlink(real, ln)
			return filepath.Join(ln, "admin.sock")
		},
		"contiene archivos ajenos": func() string {
			d := filepath.Join(base, "sucio")
			_ = os.Mkdir(d, 0700)
			_ = os.WriteFile(filepath.Join(d, "otro.txt"), []byte("x"), 0600)
			return filepath.Join(d, "admin.sock")
		},
		"es un archivo, no un directorio": func() string {
			f := filepath.Join(base, "archivo")
			_ = os.WriteFile(f, nil, 0600)
			return filepath.Join(f, "admin.sock")
		},
	}
	for nombre, mk := range casos {
		t.Run(nombre, func(t *testing.T) {
			p := mk()
			if err := secureAdminDir(agent, p, gid, false); err == nil {
				t.Fatalf("debía denegar %s", p)
			}
		})
	}
	// el directorio de sistema NO se tocó
	if mode, _, _ := statOf(t, "/run"); mode&0077 == 0 && mode != 0755 {
		t.Logf("/run con modo %o (informativo)", mode)
	}
	// el grupo administrativo igual al del socket del agente deniega
	d := filepath.Join(shortDir(t), "adm")
	if err := secureAdminDir(agent, filepath.Join(d, "admin.sock"), os.Getgid(), false); err == nil || !strings.Contains(err.Error(), "es el del socket del agente") {
		t.Fatalf("grupo del agente: %v", err)
	}
}

// Run: con la configuración correcta el canal abre con grupo y modo explícitos.
func TestRunAbreElCanalAdministrativoConPermisosVerificados(t *testing.T) {
	name, gid := otroGrupo(t)
	creds := writeCreds(t, fullCreds(map[string]string{"policy.json": runPolicy(41001, 42001)}))
	l, err := startWith(t, startOpts{creds: creds, fake: brevotest.New(t), state: t.TempDir(), adminGrp: name, strict: true}, filepath.Join(shortDir(t), "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	dm, _, dg := statOf(t, filepath.Dir(l.adminSock))
	sm, _, sg := statOf(t, l.adminSock)
	if dm != 0750 || dg != gid || sm != 0660 || sg != gid {
		t.Fatalf("dir %o grupo %d; socket %o grupo %d (grupo %d)", dm, dg, sm, sg, gid)
	}
}

// Run: un error de configuración NO degrada la seguridad: sin canal, las escrituras se
// rechazan (503) y las lecturas siguen.
func TestRunDirectorioInseguroDeshabilitaEscrituras(t *testing.T) {
	creds := writeCreds(t, fullCreds(map[string]string{"policy.json": runPolicy(uint32(os.Getuid()), 42001)}))
	// grupo administrativo = grupo primario = grupo del socket del agente (sin AllowShared)
	l, err := startWith(t, startOpts{creds: creds, fake: brevotest.New(t), state: t.TempDir(), adminGrp: myGroup(t), strict: true, noAdminDial: true}, filepath.Join(shortDir(t), "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if _, serr := os.Stat(l.adminSock); serr == nil {
		t.Fatal("el socket administrativo no debía existir")
	}
	if !strings.Contains(l.logs.String(), "directorio administrativo inseguro") || !strings.Contains(l.logs.String(), "writes_disabled") {
		t.Fatalf("log: %s", l.logs.String())
	}
	if code, b := rq2(t, l.agent, "POST", "/v1/accounts/tienda-a/operations", createBody("<html>hola</html>")); code != 503 || !strings.Contains(b, "writes_disabled") {
		t.Fatalf("preparar sin canal: %d %s", code, b)
	}
	if code, _ := l.get(t, "/health"); code != 200 {
		t.Fatalf("health: %d", code)
	}
}
