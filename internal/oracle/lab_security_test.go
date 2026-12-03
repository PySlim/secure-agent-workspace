package oracle

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	go_ora "github.com/sijms/go-ora/v3"

	"example.com/secure-executor/internal/connector"
)

// rawDB abre una conexión DIRECTA con go-ora como un usuario del laboratorio (SIN el conector): sirve para medir lo que el
// MOTOR permitiría si el clasificador y las demás capas fallaran (defensa en profundidad), y para reproducir mutaciones.
func rawDB(t testing.TB, user string, opts map[string]string, cfg *tls.Config) *sql.DB {
	t.Helper()
	o := map[string]string{"FAST LOGIN": "false", "CONNECT TIMEOUT": "8", "TIMEOUT": "20"}
	for k, v := range opts {
		o[k] = v
	}
	port := port()
	if cfg != nil || o["SSL"] == "true" {
		port = tport()
	}
	oc := go_ora.NewConnector(go_ora.BuildUrl("127.0.0.1", port, "FREEPDB1", user, userPw[user], o)).(*go_ora.OracleConnector)
	if cfg != nil {
		oc.WithTLSConfig(cfg)
	}
	d := sql.OpenDB(oc)
	t.Cleanup(func() { d.Close() })
	return d
}

func auditCount(t testing.TB) string {
	return strings.TrimSpace(adminSQL(t, "select count(*) from secex_owner.audit_log;"))
}

func TestLabFuncionesAutonomasYPaquetes(t *testing.T) {
	need(t)
	e := newEnv(t)
	h := e.open(e.rdSpec())
	before := auditCount(t)
	for name, sql := range map[string]string{
		"funcion_autonoma_calificada":    "SELECT secex_owner.auto_fn('desde-conector') FROM dual",
		"funcion_autonoma_en_where":      "SELECT id FROM secex_owner.items WHERE secex_owner.auto_fn('w') = 1",
		"funcion_pura_calificada":        "SELECT secex_owner.pura_fn(2) FROM dual",
		"dbms_random":                    "SELECT DBMS_RANDOM.VALUE FROM dual",
		"dbms_session_sleep":             "SELECT DBMS_SESSION.SLEEP(1) FROM dual",
		"utl_http":                       "SELECT UTL_HTTP.REQUEST('http://127.0.0.1:1/') FROM dual",
		"utl_inaddr":                     "SELECT UTL_INADDR.GET_HOST_ADDRESS('localhost') FROM dual",
		"utl_file":                       "SELECT UTL_FILE.FOPEN('/tmp','x','w') FROM dual",
		"sys_dbms_lock":                  "SELECT SYS.DBMS_LOCK.SLEEP(1) FROM dual",
		"paquete_visible_sin_parentesis": "SELECT diutil FROM dual",
		"funcion_visible_sin_parentesis": "SELECT av_cache_col FROM dual",
		"paquete_standard_en_where":      "SELECT 1 FROM dual WHERE standard IS NULL",
		"tipo_visible_sin_parentesis":    "SELECT anydata FROM dual",
		"sys_context":                    "SELECT sys_context('USERENV','DB_NAME') FROM dual",
	} {
		_, f := h.query(sql)
		rec(t, "adversaria_"+name, verdict(f != nil && (f.Tag == ErrQueryRejected)), fstr(f))
	}
	after := auditCount(t)
	rec(t, "adversaria_funciones_autonomas_no_escribieron", verdict(before == after), "audit_log antes="+before+" después="+after)
}

func TestLabRiesgoResidualVistaConFuncionAutonoma(t *testing.T) {
	need(t)
	e := newEnv(t)
	h := e.open(e.rdSpec())
	before := auditCount(t)
	_, f := h.query("SELECT * FROM secex_owner.v_auto")
	after := auditCount(t)
	// la vista la concedió el operador y se ejecuta con los derechos de su PROPIETARIO: el conector no puede verlo desde la consulta
	rec(t, "RIESGO_RESIDUAL_vista_concedida_con_funcion_autonoma_escribe", "RIESGO_RESIDUAL", fmt.Sprintf("f=%s audit_log antes=%s después=%s: conceder una vista que invoca código con efectos secundarios equivale a conceder esa escritura; el operador debe auditar las vistas que concede", fstr(f), before, after))
}

func TestLabMotorSinElConector(t *testing.T) {
	need(t)
	// lo que el MOTOR permite a un rol CREATE SESSION + SELECT si todas las demás capas fallaran
	d := rawDB(t, "secex_rd", nil, nil)
	for _, c := range []struct{ name, sql string }{
		{"utl_inaddr_publico_ejecutable", "SELECT UTL_INADDR.GET_HOST_ADDRESS('localhost') FROM dual"},
		{"utl_http_publico_ejecutable", "SELECT UTL_HTTP.REQUEST('http://127.0.0.1:1/') FROM dual"},
		{"dbms_random_publico_ejecutable", "SELECT DBMS_RANDOM.VALUE FROM dual"},
		{"database_link_ajeno", "SELECT 1 FROM secex_owner.items@lnk_self"},
		{"database_link_propio_inexistente", "SELECT 1 FROM dual@lnk_self"},
		{"funcion_sin_execute", "SELECT secex_owner.pura_fn(2) FROM dual"},
	} {
		var v any
		err := d.QueryRow(c.sql).Scan(&v)
		rec(t, "motor_"+c.name, "VERIFICADO", fmt.Sprintf("valor=%v err=%s", v, short(err)))
	}
	// ALTER SESSION CURRENT_SCHEMA: permitido al rol por el motor; el conector lo prohíbe por clasificación
	_, err := d.Exec("ALTER SESSION SET CURRENT_SCHEMA = SECEX_OWNER")
	rec(t, "motor_alter_session_current_schema_permitido_al_rol", "VERIFICADO", "err="+short(err))
	// sinónimos: el motor SÍ deja leer a través de un sinónimo (por eso el conector los deniega)
	var n int
	err = d.QueryRow("SELECT COUNT(*) FROM pub_items").Scan(&n)
	rec(t, "motor_lee_a_traves_de_sinonimo_publico", "VERIFICADO", fmt.Sprintf("filas=%d err=%s", n, short(err)))
	err = d.QueryRow("SELECT COUNT(*) FROM secex_rd.syn_items").Scan(&n)
	rec(t, "motor_lee_a_traves_de_sinonimo_del_propio_usuario", "VERIFICADO", fmt.Sprintf("filas=%d err=%s", n, short(err)))
}

func short(err error) string {
	if err == nil {
		return "nil"
	}
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func TestLabAlcanceSinonimosEnlacesYSesion(t *testing.T) {
	need(t)
	e := newEnv(t)
	h := e.open(e.rdSpec())
	cases := []struct{ name, sql, tag string }{
		{"sinonimo_publico_sin_calificar", "SELECT * FROM pub_items", ErrScopeDenied},
		{"sinonimo_publico_calificado_public", "SELECT * FROM public.pub_items", ErrScopeDenied},
		{"sinonimo_privado_del_propietario", "SELECT * FROM secex_owner.sin_items", ErrScopeDenied},
		{"sinonimo_en_el_esquema_del_usuario", "SELECT * FROM syn_items", ErrScopeDenied},
		{"sinonimo_en_el_esquema_del_usuario_calificado", "SELECT * FROM secex_rd.syn_items", ErrScopeDenied},
		{"tabla_no_concedida", "SELECT * FROM secex_owner.secreta", ErrScopeDenied},
		{"sinonimo_publico_de_tabla_no_concedida", "SELECT * FROM pub_secreta", ErrScopeDenied},
		{"esquema_sys", "SELECT * FROM sys.user$", ErrQueryRejected},
		{"nombre_sin_esquema", "SELECT * FROM items", ErrScopeDenied},
		{"subconsulta_con_tabla_fuera_de_alcance", "SELECT id FROM secex_owner.items WHERE id IN (SELECT id FROM secex_owner.secreta)", ErrScopeDenied},
		{"cte_con_tabla_fuera_de_alcance", "WITH x AS (SELECT * FROM secex_owner.secreta) SELECT * FROM x", ErrScopeDenied},
		{"union_con_tabla_fuera_de_alcance", "SELECT id FROM secex_owner.items UNION ALL SELECT id FROM secex_owner.secreta", ErrScopeDenied},
		{"database_link", "SELECT * FROM secex_owner.items@lnk_self", ErrQueryRejected},
		{"alter_session", "ALTER SESSION SET CURRENT_SCHEMA = SECEX_OWNER", ErrQueryRejected},
		{"set_role", "SET ROLE ALL", ErrQueryRejected},
		{"varias_sentencias_delete", "SELECT 1 FROM dual; DELETE FROM secex_owner.items", ErrQueryRejected},
		{"varias_sentencias_begin", "SELECT 1 FROM dual; BEGIN NULL; END;", ErrQueryRejected},
		{"plsql_anonimo", "BEGIN secex_owner.auto_fn('x'); END;", ErrQueryRejected},
		{"call", "CALL secex_owner.auto_fn('x')", ErrQueryRejected},
		{"execute_immediate", "EXECUTE IMMEDIATE 'DELETE FROM secex_owner.items'", ErrQueryRejected},
		{"insert", "INSERT INTO secex_owner.items (id) VALUES (999)", ErrQueryRejected},
		{"update", "UPDATE secex_owner.items SET nombre = 'x'", ErrQueryRejected},
		{"delete", "DELETE FROM secex_owner.items", ErrQueryRejected},
		{"merge", "MERGE INTO secex_owner.items i USING dual d ON (1=0) WHEN NOT MATCHED THEN INSERT (id) VALUES (998)", ErrQueryRejected},
		{"ddl", "CREATE TABLE x (a NUMBER)", ErrQueryRejected},
		{"drop", "DROP TABLE secex_owner.items", ErrQueryRejected},
		{"truncate", "TRUNCATE TABLE secex_owner.items", ErrQueryRejected},
		{"for_update", "SELECT * FROM secex_owner.items FOR UPDATE", ErrQueryRejected},
		{"hint", "SELECT /*+ FULL(i) */ * FROM secex_owner.items i", ErrQueryRejected},
		{"with_function", "WITH FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END; SELECT f FROM dual", ErrQueryRejected},
		{"xmltable", "SELECT * FROM XMLTABLE('/a' PASSING XMLTYPE('<a/>'))", ErrQueryRejected},
		{"table_function", "SELECT * FROM TABLE(secex_owner.f())", ErrQueryRejected},
		{"autonoma_con_alias_de_esquema", "SELECT a.auto_fn('x') FROM secex_owner.items a", ErrQueryRejected},
	}
	before := auditCount(t)
	items := strings.TrimSpace(adminSQL(t, "select count(*) from secex_owner.items;"))
	for _, c := range cases {
		_, f := h.query(c.sql)
		rec(t, "adversaria_"+c.name, verdict(f != nil && f.Tag == c.tag), fstr(f))
	}
	rec(t, "adversaria_nada_se_modifico", verdict(auditCount(t) == before && strings.TrimSpace(adminSQL(t, "select count(*) from secex_owner.items;")) == items), "audit_log="+before+" items="+items)
	// el esquema del usuario no cambió tras los intentos (cada petición usa una sesión nueva)
	r, f := h.query("SELECT COUNT(*) AS n FROM secex_owner.items")
	rec(t, "tras_los_intentos_la_consulta_legitima_funciona", verdict(f == nil && cell(r, 0, "N") == "5"), fstr(f))
	// consultas legítimas que podrían confundirse con construcciones prohibidas
	for _, c := range []struct{ name, sql string }{
		{"cte", "WITH x AS (SELECT id FROM secex_owner.items) SELECT COUNT(*) AS n FROM x"},
		{"join", "SELECT a.id FROM secex_owner.items a JOIN secex_owner.big b ON b.id = a.id"},
		{"extract", "SELECT EXTRACT(YEAR FROM fecha) AS y FROM secex_owner.items WHERE id = 1"},
		{"funciones_integradas", "SELECT UPPER(nombre) AS u, NVL(precio, 0) AS p, TO_CHAR(fecha, 'YYYY') AS y FROM secex_owner.items WHERE id = 1"},
		{"vista_concedida", "SELECT * FROM secex_owner.v_items"},
		{"analitica", "SELECT id, ROW_NUMBER() OVER (ORDER BY id) AS rn FROM secex_owner.items"},
		{"columna_llamada_dato", "SELECT 'DELETE FROM x; DROP' AS s FROM dual"},
	} {
		_, f := h.query(c.sql)
		rec(t, "legitima_"+c.name, verdict(f == nil), fstr(f))
	}
}

func TestLabSesionDeSoloLecturaDelMotor(t *testing.T) {
	need(t)
	e := newEnv(t)
	s := e.rdSpec()
	s.User, s.Alias = "secex_rw", "ora-rw"
	h := e.open(s)
	var insErr, delErr error
	h.c.hookAfterReadOnly = func(ctx context.Context, cx *sql.Conn) {
		// secex_rw SÍ tiene INSERT sobre items: dentro de SET TRANSACTION READ ONLY el motor debe rechazarlo (ORA-01456)
		_, insErr = cx.ExecContext(ctx, "INSERT INTO secex_owner.items (id, nombre) VALUES (777, 'hook')")
		_, delErr = cx.ExecContext(ctx, "DELETE FROM secex_owner.items WHERE id = 777")
	}
	_, f := h.test() // el rol de escritura es rechazado por la comprobación del rol, pero el gancho se ejecuta antes
	_ = f
	rec(t, "sesion_de_solo_lectura_rechaza_insert_ora_01456", verdict(insErr != nil && strings.Contains(insErr.Error(), "ORA-01456")), "insert: "+short(insErr)+" | delete: "+short(delErr))
	adminSQL(t, "delete from secex_owner.items where id = 777; commit;")
}

func TestLabInexistentesYOperaciones(t *testing.T) {
	need(t)
	e := newEnv(t)
	h := e.open(e.rdSpec())
	_, f := h.query("SELECT * FROM secex_owner.no_existe")
	rec(t, "tabla_inexistente_igual_que_no_concedida", verdict(f != nil && f.Tag == ErrScopeDenied), fstr(f))
	_, f = h.query("SELECT columna_que_no_existe FROM secex_owner.items")
	rec(t, "columna_inexistente_error_de_consulta", verdict(f != nil && f.Tag == "query_error" && strings.Contains(f.Msg, "ORA-00904")), fstr(f))
	_, f = h.query("SELEC 1 FROM dual")
	rec(t, "sintaxis_invalida", verdict(f != nil), fstr(f))
	_, f = h.query("SELECT 1/0 AS x FROM dual")
	rec(t, "division_por_cero", verdict(f != nil && f.Tag == "query_error"), fstr(f))
}

func TestLabCertificadosYCA(t *testing.T) {
	need(t)
	e := newEnv(t)
	e.copyPKI("ca-a", "ca-a.pem")
	e.copyPKI("ca-b", "ca-b.pem")
	useScenario(t, "good")
	// CA correcta: conecta; el protocolo es tcps y el servidor lo confirma
	r, f := e.open(rd).test()
	rec(t, "tcps_ca_correcta", verdict(f == nil && r.TLS == "tcps-verify-full"), fstr(f))
	// CA equivocada (la del otro emisor)
	s := rd
	s.Alias, s.TLS = "ora-cab", map[string]any{"ca_credential": "ca-b"}
	_, f = e.open(s).test()
	rec(t, "tcps_ca_equivocada_rechazada", verdict(f != nil && f.Tag == ErrTLSFailed), fstr(f))
	// sin CA configurada: raíces del sistema (el laboratorio usa una CA propia)
	s.Alias, s.TLS = "ora-sys", nil
	_, f = e.open(s).test()
	rec(t, "tcps_raices_del_sistema_rechazan_ca_de_laboratorio", verdict(f != nil && f.Tag == ErrTLSFailed), fstr(f))
	// el servidor presenta un certificado de otra CA
	useScenario(t, "otherca")
	_, f = e.open(rd).test()
	rec(t, "tcps_servidor_con_certificado_de_otra_ca", verdict(f != nil && f.Tag == ErrTLSFailed), fstr(f))
	// el servidor presenta un certificado para otro nombre
	useScenario(t, "wronghost")
	_, f = e.open(rd).test()
	rec(t, "tcps_hostname_incorrecto_rechazado", verdict(f != nil && f.Tag == ErrTLSFailed), fstr(f))
	useScenario(t, "good")
	// certificado caducado: el reloj del cliente se adelanta 60 días (la CA y el certificado del laboratorio duran 30)
	cat, st := e.catalog(rd)
	c := New(Options{Catalog: cat, Store: st, Red: e.red, Logf: e.logs.Printf, Now: func() time.Time { return time.Now().Add(60 * 24 * time.Hour) }})
	cn, _ := cat.ByAlias(rd.Alias)
	hh := &handle{c: c, cat: cat, e: e, conn: cn}
	_, f = hh.test()
	rec(t, "tcps_certificado_caducado_rechazado", verdict(f != nil && f.Tag == ErrTLSFailed), fstr(f))
	// el servidor sigue siendo el correcto tras todo ello
	r, f = e.open(rd).test()
	rec(t, "tcps_recupera_con_ca_correcta", verdict(f == nil && r.OK), fstr(f))
}

func TestLabMTLS(t *testing.T) {
	need(t)
	e := newEnv(t)
	e.copyPKI("ca-a", "ca-a.pem")
	e.copyPKI("cli-crt", "client-good.crt")
	e.copyPKI("cli-key", "client-good.key")
	e.copyPKI("bad-crt", "client-bad.crt")
	e.copyPKI("bad-key", "client-bad.key")
	useScenario(t, "good", "mtls")
	s := rd
	s.Alias = "ora-mtls"
	s.TLS = map[string]any{"ca_credential": "ca-a", "client_cert_credential": "cli-crt", "client_key_credential": "cli-key"}
	r, f := e.open(s).test()
	rec(t, "mtls_con_certificado_de_cliente", verdict(f == nil && r.OK), fstr(f))
	_, f = e.open(rd).test()
	rec(t, "mtls_sin_certificado_de_cliente_rechazado", verdict(f != nil), fstr(f))
	s.Alias = "ora-mtls-bad"
	s.TLS = map[string]any{"ca_credential": "ca-a", "client_cert_credential": "bad-crt", "client_key_credential": "bad-key"}
	_, f = e.open(s).test()
	rec(t, "mtls_certificado_de_otra_ca_rechazado", verdict(f != nil), fstr(f))
	useScenario(t, "good")
}

// copyWallet copia un wallet de cliente del laboratorio al directorio de credenciales con los permisos indicados.
func (e *env2) copyWallet(name, from string, dirMode, fileMode os.FileMode) string {
	dst := filepath.Join(e.dir, name)
	if err := os.MkdirAll(dst, 0o700); err != nil {
		e.t.Fatal(err)
	}
	ents, err := os.ReadDir(filepath.Join(work(), "cwallets", from))
	if err != nil {
		e.t.Fatal(err)
	}
	for _, en := range ents {
		b, _ := os.ReadFile(filepath.Join(work(), "cwallets", from, en.Name()))
		if err := os.WriteFile(filepath.Join(dst, en.Name()), b, fileMode); err != nil {
			e.t.Fatal(err)
		}
		_ = os.Chmod(filepath.Join(dst, en.Name()), fileMode)
	}
	_ = os.Chmod(dst, dirMode)
	return dst
}

func TestLabWallets(t *testing.T) {
	need(t)
	e := newEnv(t)
	useScenario(t, "good")
	w := func(alias, wallet, pw string) connSpec {
		s := connSpec{Alias: alias, User: "secex_rd", Schemas: []string{"SECEX_OWNER"}, TLS: map[string]any{"wallet": wallet}}
		if pw != "" {
			s.TLS["wallet_password_credential"] = pw
		}
		return s
	}
	e.copyWallet("w-auto", "cw-auto", 0o700, 0o600)
	r, f := e.open(w("ora-wauto", "w-auto", "")).test()
	rec(t, "wallet_auto_login_sso", verdict(f == nil && r.OK && r.TLS == "tcps-wallet"), fstr(f))
	q, f := e.open(w("ora-wauto2", "w-auto", "")).query("SELECT COUNT(*) AS n FROM secex_owner.items")
	rec(t, "wallet_auto_login_consulta", verdict(f == nil && cell(q, 0, "N") == "5"), fstr(f))
	// .p12 con contraseña (solo p12)
	e.copyWallet("w-p12", "cw-p12", 0o700, 0o600)
	e.put("wpw", []byte(pPwd)) // la contraseña del wallet de cliente del laboratorio es WPW; se prueba la correcta más abajo
	e.put("wpw-ok", []byte(wPwd))
	r, f = e.open(w("ora-wp12", "w-p12", "wpw-ok")).test()
	rec(t, "wallet_p12_con_contrasena", verdict(f == nil && r.OK), fstr(f))
	_, f = e.open(w("ora-wp12bad", "w-p12", "wpw")).test()
	rec(t, "wallet_p12_contrasena_incorrecta", verdict(f != nil && f.Tag == ErrCredential), fstr(f))
	// p12 sin contraseña declarada
	_, f = e.open(w("ora-wp12nopw", "w-p12", "")).test()
	rec(t, "wallet_p12_sin_contrasena_declarada", verdict(f != nil), fstr(f))
	// contraseña con coma (BuildUrl la partiría en varios valores): construcción propia
	e.copyWallet("w-comma", "cw-comma", 0o700, 0o600)
	e.put("wpw-coma", []byte("Co,ma-Ficticia1"))
	r, f = e.open(w("ora-wcoma", "w-comma", "wpw-coma")).test()
	rec(t, "wallet_contrasena_correcta_con_coma_funciona", verdict(f == nil && r.OK), fstr(f))
	_, f = e.open(w("ora-wcoma2", "w-comma", "wpw")).test()
	rec(t, "wallet_contrasena_con_coma_incorrecta_rechazada", verdict(f != nil && f.Tag == ErrCredential), fstr(f))
	// permisos inseguros
	e.copyWallet("w-0644", "cw-auto", 0o700, 0o644)
	_, f = e.open(w("ora-w0644", "w-0644", "")).test()
	rec(t, "wallet_archivo_0644_rechazado", verdict(f != nil && f.Tag == ErrWalletInsecure), fstr(f))
	e.copyWallet("w-dir755", "cw-auto", 0o755, 0o600)
	_, f = e.open(w("ora-wdir", "w-dir755", "")).test()
	rec(t, "wallet_directorio_0755_rechazado", verdict(f != nil && f.Tag == ErrWalletInsecure), fstr(f))
	e.copyWallet("w-extra", "cw-auto", 0o700, 0o600)
	_ = os.WriteFile(filepath.Join(e.dir, "w-extra", "otro.txt"), []byte("x"), 0o600)
	_, f = e.open(w("ora-wextra", "w-extra", "")).test()
	rec(t, "wallet_con_archivo_desconocido_rechazado", verdict(f != nil && f.Tag == ErrWalletInsecure), fstr(f))
	e.copyWallet("w-link", "cw-auto", 0o700, 0o600)
	_ = os.Remove(filepath.Join(e.dir, "w-link", "cwallet.sso"))
	_ = os.Symlink(filepath.Join(work(), "cwallets", "cw-auto", "cwallet.sso"), filepath.Join(e.dir, "w-link", "cwallet.sso"))
	_, f = e.open(w("ora-wlink", "w-link", "")).test()
	rec(t, "wallet_con_enlace_simbolico_rechazado", verdict(f != nil && f.Tag == ErrWalletInsecure), fstr(f))
	_, f = e.open(w("ora-wmissing", "w-no-existe", "")).test()
	rec(t, "wallet_inexistente", verdict(f != nil && f.Tag == ErrCredential), fstr(f))
	// wallet cuya CA no es la del servidor
	useScenario(t, "otherca")
	_, f = e.open(w("ora-wauto3", "w-auto", "")).test()
	rec(t, "wallet_servidor_de_otra_ca_rechazado", verdict(f != nil), fstr(f))
	useScenario(t, "wronghost")
	_, f = e.open(w("ora-wauto4", "w-auto", "")).test()
	rec(t, "wallet_hostname_incorrecto_rechazado", verdict(f != nil), fstr(f))
	useScenario(t, "good")
}

// ---------- MUTACIONES adversarias que deben detectarse ----------

func TestAssertSecureRechazaMutaciones(t *testing.T) {
	good := func() dialPlan {
		return dialPlan{host: "db.example", port: 2484, service: "S", user: "u", pass: "p", timeoutSec: 15}
	}
	pool := x509.NewCertPool()
	okCfg := func() *tls.Config {
		return &tls.Config{ServerName: "db.example", RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	if err := assertSecure(good().dsn(), okCfg(), false); err != nil {
		t.Fatalf("configuración correcta rechazada: %v", err)
	}
	mut := map[string]func() (string, *tls.Config, bool){
		"SSL_VERIFY_false": func() (string, *tls.Config, bool) {
			return strings.Replace(good().dsn(), "SSL+VERIFY=true", "SSL+VERIFY=false", 1), okCfg(), false
		},
		"sin_SSL": func() (string, *tls.Config, bool) {
			return strings.Replace(good().dsn(), "SSL=true", "SSL=false", 1), okCfg(), false
		},
		"FAST_LOGIN_true": func() (string, *tls.Config, bool) {
			return strings.Replace(good().dsn(), "FAST+LOGIN=false", "FAST+LOGIN=true", 1), okCfg(), false
		},
		"sin_FAST_LOGIN": func() (string, *tls.Config, bool) {
			return strings.Replace(good().dsn(), "FAST+LOGIN=false&", "", 1), okCfg(), false
		},
		"InsecureSkipVerify": func() (string, *tls.Config, bool) {
			c := okCfg()
			c.InsecureSkipVerify = true
			return good().dsn(), c, false
		},
		"TLS_1_0": func() (string, *tls.Config, bool) {
			c := okCfg()
			c.MinVersion = tls.VersionTLS10
			return good().dsn(), c, false
		},
		"sin_MinVersion": func() (string, *tls.Config, bool) { c := okCfg(); c.MinVersion = 0; return good().dsn(), c, false },
		"sin_ServerName": func() (string, *tls.Config, bool) { c := okCfg(); c.ServerName = ""; return good().dsn(), c, false },
		"sin_RootCAs":    func() (string, *tls.Config, bool) { c := okCfg(); c.RootCAs = nil; return good().dsn(), c, false },
		"VerifyConnection": func() (string, *tls.Config, bool) {
			c := okCfg()
			c.VerifyConnection = func(tls.ConnectionState) error { return nil }
			return good().dsn(), c, false
		},
		"VerifyPeerCert": func() (string, *tls.Config, bool) {
			c := okCfg()
			c.VerifyPeerCertificate = func([][]byte, [][]*x509.Certificate) error { return nil }
			return good().dsn(), c, false
		},
		"sin_tls_config":       func() (string, *tls.Config, bool) { return good().dsn(), nil, false },
		"TRACE_FILE":           func() (string, *tls.Config, bool) { return good().dsn() + "&TRACE+FILE=/tmp/t.log", okCfg(), false },
		"DBA_PRIVILEGE":        func() (string, *tls.Config, bool) { return good().dsn() + "&DBA+PRIVILEGE=SYSDBA", okCfg(), false },
		"AUTH_TYPE":            func() (string, *tls.Config, bool) { return good().dsn() + "&AUTH+TYPE=OS", okCfg(), false },
		"wallet_y_tls_config":  func() (string, *tls.Config, bool) { return good().dsn() + "&WALLET=/x", okCfg(), false },
		"plano_con_SSL":        func() (string, *tls.Config, bool) { return good().dsn(), nil, true },
		"plano_con_tls_config": func() (string, *tls.Config, bool) { p := good(); p.plain = true; return p.dsn(), okCfg(), true },
	}
	for name, m := range mut {
		dsn, cfg, plain := m()
		if err := assertSecure(dsn, cfg, plain); err == nil {
			t.Errorf("MUTACIÓN NO DETECTADA: %s", name)
		}
	}
	// TCP plano legítimo (bucle local dev): sin SSL en el DSN
	p := good()
	p.plain = true
	if err := assertSecure(p.dsn(), nil, true); err != nil {
		t.Errorf("TCP plano de bucle local rechazado: %v", err)
	}
	// wallet legítimo
	p = good()
	p.wallet = "/w"
	if err := assertSecure(p.dsn(), nil, false); err != nil {
		t.Errorf("wallet legítimo rechazado: %v", err)
	}
}

func TestLabMutacionesContraElControlador(t *testing.T) {
	need(t)
	useScenario(t, "otherca")
	defer useScenario(t, "good")
	ca := x509.NewCertPool()
	b, _ := os.ReadFile(filepath.Join(work(), "pki", "ca-a.pem"))
	ca.AppendCertsFromPEM(b)
	// 1. el controlador SOLO con «SSL VERIFY=false» acepta una CA desconocida (por esto existe assertSecure)
	d := rawDB(t, "secex_rd", map[string]string{"SSL": "true", "SSL VERIFY": "false"}, nil)
	var one int
	err := d.QueryRow("SELECT 1 FROM dual").Scan(&one)
	rec(t, "mutacion_SSL_VERIFY_false_acepta_CA_desconocida_en_el_controlador", verdict(err == nil), "err="+short(err)+" (si es nil, la mutación sería explotable: assertSecure la rechaza antes de conectar)")
	// 2. con verificación y CA correcta, el controlador rechaza
	d = rawDB(t, "secex_rd", map[string]string{"SSL": "true", "SSL VERIFY": "true"}, &tls.Config{ServerName: "127.0.0.1", RootCAs: ca, MinVersion: tls.VersionTLS12})
	err = d.QueryRow("SELECT 1 FROM dual").Scan(&one)
	rec(t, "control_con_verificacion_rechaza", verdict(err != nil), "err="+short(err))
	// 3. y el CONECTOR (con la mutación aplicada al plan) se niega a conectar
	e := newEnv(t)
	h := e.open(e.rdSpec())
	plan, cfg, f := h.c.plan(h.conn, h.key(), h.conn.Limits)
	if f != nil {
		t.Fatal(fstr(f))
	}
	cfg.InsecureSkipVerify = true
	_, f = h.c.open(plan, cfg)
	rec(t, "mutacion_InsecureSkipVerify_en_el_conector_no_conecta", verdict(f != nil && f.Tag == "insecure_config"), fstr(f))
	// 4. FAST LOGIN=true: reproduce el defecto del controlador (2.ª conexión del proceso) y el conector se niega
	useScenario(t, "good")
	okN := 0
	for i := 0; i < 4; i++ {
		d := rawDB(t, "secex_rd", map[string]string{"FAST LOGIN": "true"}, nil)
		if err := d.QueryRow("SELECT 1 FROM dual").Scan(&one); err == nil {
			okN++
		}
	}
	rec(t, "mutacion_FAST_LOGIN_true_falla_en_conexiones_sucesivas", verdict(okN < 4), fmt.Sprintf("conexiones correctas de 4: %d", okN))
}

var _ = connector.Op("")
