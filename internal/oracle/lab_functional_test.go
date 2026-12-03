package oracle

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/secure-executor/internal/connector"
)

func TestLabConexionesValidasEInvalidas(t *testing.T) {
	need(t)
	e := newEnv(t)
	// service name + identidad fuerte (PDB e instancia)
	s := e.rdSpec()
	s.Pin = map[string]any{"pdb": "FREEPDB1", "instance": "FREE"}
	r, f := e.open(s).test()
	rec(t, "service_name_con_pin_pdb_instancia", verdict(f == nil && r.Identity.PDB == "verified" && r.Identity.Instance == "verified" && strings.HasPrefix(r.TargetCheck, "strong")), fmt.Sprintf("r=%+v f=%s", r, fstr(f)))
	// PDB incorrecta
	s2 := e.rdSpec()
	s2.Pin = map[string]any{"pdb": "OTRAPDB"}
	_, f = e.open(s2).test()
	rec(t, "pdb_incorrecta_rechazada", verdict(f != nil && f.Tag == ErrTargetMismatch), fstr(f))
	// instancia incorrecta
	s2.Pin = map[string]any{"instance": "OTRA"}
	_, f = e.open(s2).test()
	rec(t, "instancia_incorrecta_rechazada", verdict(f != nil && f.Tag == ErrTargetMismatch), fstr(f))
	// servicio inexistente
	s3 := e.rdSpec()
	s3.Service = "NOEXISTE"
	_, f = e.open(s3).test()
	rec(t, "servicio_inexistente_rechazado", verdict(f != nil && (f.Tag == ErrTargetMismatch || f.Tag == ErrConnectFailed)), fstr(f))
	// contraseña incorrecta (la credencial del archivo es de otro usuario)
	s4 := e.rdSpec()
	h := e.open(s4)
	e.put("pw-"+s4.Alias, []byte("Incorrecta-Ficticia9"))
	_, f = h.test()
	rec(t, "contrasena_incorrecta", verdict(f != nil && f.Tag == ErrAuthFailed), fstr(f))
	// usuario inexistente
	s5 := e.rdSpec()
	s5.User = "secex_nadie"
	userPw["secex_nadie"] = "Nadie-Ficticia1"
	_, f = e.open(s5).test()
	rec(t, "usuario_inexistente", verdict(f != nil && f.Tag == ErrAuthFailed), fstr(f))
	// SID con TCP en bucle local (dev): la instancia debe coincidir
	// un SID conecta a la RAÍZ del CDB, no a una PDB: el usuario de la PDB no existe allí
	_, f = e.open(connSpec{Alias: "ora-sidpdb", User: "secex_rd", SID: "FREE", Plain: true}).test()
	rec(t, "sid_conecta_a_la_raiz_usuario_de_pdb_rechazado", verdict(f != nil && f.Tag == ErrAuthFailed), fstr(f))
	sid := connSpec{Alias: "ora-sid", User: "c##secex_rd", SID: "FREE", Plain: true, Pin: map[string]any{"pdb": "CDB$ROOT"}}
	r, f = e.open(sid).test()
	rec(t, "sid_tcp_bucle_local_dev", verdict(f == nil && r.TLS == "disabled-loopback" && r.Identity.Service == "sid-instance"), fmt.Sprintf("r=%+v f=%s", r, fstr(f)))
	sid.SID = "OTRO"
	_, f = e.open(sid).test()
	rec(t, "sid_incorrecto", verdict(f != nil), fstr(f))
	// TCP (sin TLS) contra el puerto TCPS y viceversa: nunca una degradación silenciosa
	pl := connSpec{Alias: "ora-pl", User: "secex_rd", Plain: true, Port: tport()}
	_, f = e.open(pl).test()
	rec(t, "tcp_contra_puerto_tcps_falla", verdict(f != nil), fstr(f))
	tl := e.rdSpec()
	tl.Port = port()
	_, f = e.open(tl).test()
	rec(t, "tcps_contra_puerto_tcp_falla", verdict(f != nil), fstr(f))
}

func TestLabRolesInadecuados(t *testing.T) {
	need(t)
	e := newEnv(t)
	for _, u := range []struct{ user, want string }{{"secex_bad", "SELECT ANY TABLE"}, {"secex_rw", "INSERT"}, {"secex_exec", "EXECUTE"}, {"secex_rolepriv", "CREATE TABLE"}} {
		s := e.rdSpec()
		s.Alias, s.User = "ora-"+strings.TrimPrefix(u.user, "secex_"), u.user
		h := e.open(s)
		_, f := h.test()
		rec(t, "rol_inadecuado_"+u.user, verdict(f != nil && f.Tag == ErrRoleNotReadOnly && strings.Contains(f.Msg, u.want)), fstr(f))
		// la consulta tampoco se ejecuta
		_, f = h.query("SELECT 1 FROM dual")
		rec(t, "rol_inadecuado_bloquea_consultas_"+u.user, verdict(f != nil && f.Tag == ErrRoleNotReadOnly), fstr(f))
	}
	// sin límite de CPU: aviso, no bloqueo
	s := e.rdSpec()
	s.Alias, s.User = "ora-rnp", "secex_rnp"
	r, f := e.open(s).test()
	rec(t, "sin_cpu_per_call_avisa", verdict(f == nil && len(r.Warnings) == 1 && strings.Contains(r.Warnings[0], "CPU_PER_CALL")), fmt.Sprintf("r=%+v f=%s", r, fstr(f)))
	r, f = e.open(e.rdSpec()).test()
	rec(t, "con_cpu_per_call_sin_avisos", verdict(f == nil && len(r.Warnings) == 0), fmt.Sprintf("warnings=%v", r.Warnings))
}

func TestLabUsuarioSinPermisos(t *testing.T) {
	need(t)
	e := newEnv(t)
	s := e.rdSpec()
	s.Alias, s.User = "ora-none", "secex_none"
	h := e.open(s)
	r, f := h.test()
	rec(t, "usuario_sin_permisos_test_ok", verdict(f == nil && r.ReadOnlyRole), fmt.Sprintf("%v", fstr(f)))
	tb, f := h.read(OpTables, nil)
	rows := -1
	if f == nil {
		rows = tb.(*Result).RowCount
	}
	rec(t, "usuario_sin_permisos_no_ve_tablas", verdict(f == nil && rows == 0), fmt.Sprintf("filas=%d f=%s", rows, fstr(f)))
	_, f = h.query("SELECT * FROM secex_owner.items")
	rec(t, "usuario_sin_permisos_consulta_denegada", verdict(f != nil && f.Tag == ErrScopeDenied), fstr(f))
	_, f = h.read(OpColumns, map[string]string{"table": "SECEX_OWNER.ITEMS"})
	cols := 0
	if f == nil {
		res, _ := h.read(OpColumns, map[string]string{"table": "SECEX_OWNER.ITEMS"})
		cols = res.(*Result).RowCount
	}
	rec(t, "usuario_sin_permisos_no_ve_columnas", verdict(cols == 0), fmt.Sprintf("columnas=%d f=%s", cols, fstr(f)))
}

func TestLabConsultasParametrizadas(t *testing.T) {
	need(t)
	e := newEnv(t)
	h := e.open(e.rdSpec())
	r, f := h.query("SELECT id, nombre FROM secex_owner.items WHERE id = :1 AND nombre = :2", "1", "uno")
	rec(t, "parametros_posicionales", verdict(f == nil && r.RowCount == 1 && cell(r, 0, "NOMBRE") == "uno"), fmt.Sprintf("f=%s", fstr(f)))
	// una cadena con apariencia de inyección es DATO, no SQL
	r, f = h.query("SELECT id FROM secex_owner.items WHERE nombre = :1", "x' OR '1'='1")
	rec(t, "parametro_con_inyeccion_es_dato", verdict(f == nil && r.RowCount == 0), fmt.Sprintf("f=%s", fstr(f)))
	r, f = h.query("SELECT id FROM secex_owner.items WHERE nombre = :1 OR :1 IS NULL ORDER BY id")
	_ = r
	rec(t, "parametros_incorrectos_rechazados", verdict(f != nil && f.Tag == ErrBadRequest), fstr(f))
	r, f = h.query("SELECT id FROM secex_owner.items WHERE nombre = :1", "ñandú ✓ 日本")
	rec(t, "parametro_utf8", verdict(f == nil && r.RowCount == 1 && cell(r, 0, "ID") == "4"), fmt.Sprintf("f=%s", fstr(f)))
	r, f = h.query("SELECT id FROM secex_owner.items WHERE nombre IS NULL AND cantidad = TO_NUMBER(:1)", "30")
	rec(t, "parametro_numerico_por_to_number", verdict(f == nil && r.RowCount == 1), fmt.Sprintf("f=%s", fstr(f)))
}

func TestLabMetadatos(t *testing.T) {
	need(t)
	e := newEnv(t)
	h := e.open(e.rdSpec())
	sc, f := h.read(OpSchemas, nil)
	rec(t, "esquemas", verdict(f == nil && sc.(*Result).RowCount == 1 && cell(sc.(*Result), 0, "SCHEMA") == "SECEX_OWNER"), fmt.Sprintf("f=%s r=%v", fstr(f), sc))
	tb, f := h.read(OpTables, nil)
	var names []string
	if f == nil {
		r := tb.(*Result)
		for i := range r.Rows {
			names = append(names, cell(r, i, "NAME")+":"+cell(r, i, "KIND"))
		}
	}
	joined := strings.Join(names, ",")
	rec(t, "tablas_y_vistas_solo_las_concedidas", verdict(strings.Contains(joined, "ITEMS:table") && strings.Contains(joined, "V_ITEMS:view") && !strings.Contains(joined, "SECRETA") && !strings.Contains(joined, "SIN_ITEMS")), joined)
	co, f := h.read(OpColumns, map[string]string{"table": "SECEX_OWNER.TIPOS"})
	var cols []string
	if f == nil {
		r := co.(*Result)
		for i := range r.Rows {
			cols = append(cols, cell(r, i, "NAME")+" "+cell(r, i, "TYPE"))
		}
	}
	rec(t, "columnas_y_tipos_oracle", verdict(len(cols) == 14), strings.Join(cols, "; "))
	co, f = h.read(OpColumns, map[string]string{"table": "secex_owner.secreta"})
	n := -1
	if f == nil {
		n = co.(*Result).RowCount
	}
	rec(t, "columnas_de_tabla_no_concedida_vacio", verdict(n == 0), fmt.Sprintf("n=%d f=%s", n, fstr(f)))
	_, f = h.read(OpColumns, map[string]string{"table": "SYS.USER$"})
	rec(t, "columnas_de_esquema_fuera_de_alcance", verdict(f != nil && f.Tag == ErrScopeDenied), fstr(f))
	_, f = h.read(OpTables, map[string]string{"schema": "SYS"})
	rec(t, "tablas_de_esquema_fuera_de_alcance", verdict(f != nil && f.Tag == ErrScopeDenied), fstr(f))
}

func TestLabTipos(t *testing.T) {
	need(t)
	e := newEnv(t)
	h := e.open(e.rdSpec())
	r, f := h.query("SELECT * FROM secex_owner.tipos WHERE id <= 5 ORDER BY id")
	if f != nil {
		t.Fatal(fstr(f))
	}
	var tp []string
	for _, c := range r.Columns {
		tp = append(tp, c.Name+":"+c.Type)
	}
	rec(t, "tipos_clases_de_columna", "VERIFICADO", strings.Join(tp, " "))
	for _, c := range []struct {
		name, col string
		row       int
		want      string
	}{
		{"number_38_digitos_exacto", "N_ALTA", 0, "12345678901234567890.1234567891"},
		{"number_sin_precision_exacto", "N_LIBRE", 0, "0.1000000000000000055511151231257827"},
		{"varchar2_utf8", "TEXTO", 0, "niño ✓ 日本"},
		{"nvarchar2_utf8", "NTEXTO", 0, "éè"},
		{"date_sin_zona", "FECHA", 0, "1999-12-31T00:00:00"},
		{"timestamp9_nanosegundos", "TS9", 0, "2026-01-02T03:04:05.123456789"},
		{"timestamp_tz_offset", "TSTZ", 0, "2026-01-02T03:04:05.123456789-05:00"},
		{"timestamp_ltz", "TSLTZ", 0, "2026-01-02T03:04:05"},
		{"binary_double", "BD", 0, "3.141592653589793"},
		{"binary_float", "BF", 0, "1.5"},
		{"raw_hex", "RAW_C", 0, "deadbeef"},
		{"clob_corto", "CLOB_C", 0, "clob corto"},
		{"blob_hex", "BLOB_C", 0, "cafebabe"},
		{"raw_nulo", "RAW_C", 1, "<NULL>"},
		// LIMITACIÓN del controlador (verificada): EMPTY_CLOB()/EMPTY_BLOB() llegan como NULL; se distinguen con IS NULL en SQL
		{"lob_vacio_llega_como_nulo_clob", "CLOB_C", 1, "<NULL>"},
		{"lob_vacio_llega_como_nulo_blob", "BLOB_C", 1, "<NULL>"},
		{"nulos_fila3_number", "N_ALTA", 2, "<NULL>"},
		{"nulos_fila3_raw", "RAW_C", 2, "<NULL>"},
		{"nulos_fila3_clob", "CLOB_C", 2, "<NULL>"},
		{"nulos_fila3_blob", "BLOB_C", 2, "<NULL>"},
		{"nulos_fila3_texto", "TEXTO", 2, "<NULL>"},
		{"tstz_utc_mas_cero", "TSTZ", 1, "2026-06-01T12:00:00"},
		{"tstz_region_madrid", "TSTZ", 3, "2026-06-01T12:00:00+02:00"},
		{"number_negativo_diminuto", "N_LIBRE", 3, "-0.000000000000000000000000000001"},
		{"number_38_nueves", "N_LIBRE", 4, "99999999999999999999999999999999999999"},
		{"number_negativo_escala", "N_ALTA", 4, "-0.0000000001"},
	} {
		got := cell(r, c.row, c.col)
		rec(t, "tipo_"+c.name, verdict(got == c.want), fmt.Sprintf("esperado=%q obtenido=%q", c.want, got))
	}
	// LOB vacío vs NULL: IS NULL lo distingue (el controlador los entrega igual)
	r, f = h.query("SELECT CASE WHEN clob_c IS NULL THEN 'nulo' ELSE 'vacio' END AS c, CASE WHEN blob_c IS NULL THEN 'nulo' ELSE 'vacio' END AS b, LENGTH(clob_c) AS l FROM secex_owner.tipos WHERE id IN (2, 3) ORDER BY id")
	rec(t, "lob_vacio_vs_nulo_se_distingue_con_IS_NULL", verdict(f == nil && cell(r, 0, "C") == "vacio" && cell(r, 0, "B") == "vacio" && cell(r, 0, "L") == "0" && cell(r, 1, "C") == "nulo" && cell(r, 1, "L") == "<NULL>"), fmt.Sprintf("f=%s", fstr(f)))
	// TIMESTAMP WITH TIME ZONE con desplazamiento +00:00: el controlador lo entrega como UTC sin marca; TO_CHAR lo conserva
	r, f = h.query("SELECT TO_CHAR(tstz, 'YYYY-MM-DD\"T\"HH24:MI:SS.FF3TZH:TZM') AS z FROM secex_owner.tipos WHERE id = 2")
	rec(t, "tstz_cero_exacto_con_TO_CHAR", verdict(f == nil && cell(r, 0, "Z") == "2026-06-01T12:00:00.000+00:00"), fmt.Sprintf("%s %s", cell(r, 0, "Z"), fstr(f)))
	// CLOB de 240000 caracteres cabe en el tope de 1 MiB: llega íntegro
	r, f = h.query("SELECT clob_c FROM secex_owner.tipos WHERE id = 6")
	rec(t, "clob_240000_caracteres_integro", verdict(f == nil && r.RowCount == 1 && len(cell(r, 0, "CLOB_C")) == 240000), fmt.Sprintf("f=%s", fstr(f)))
	s2 := e.rdSpec()
	s2.Alias = "ora-clob"
	s2.Limits = map[string]any{"max_bytes": 4096}
	r, f = e.open(s2).query("SELECT id, clob_c FROM secex_owner.tipos WHERE id = 6")
	rec(t, "clob_grande_trunca_por_bytes_sin_fila_parcial", verdict(f == nil && r.Truncated && r.TruncatedBy == "max_bytes" && r.RowCount == 0), fmt.Sprintf("f=%s", fstr(f)))
	// el tipo de objeto: las clases por tipo de valor
	r, _ = h.query("SELECT 1.5 AS n, 'a' AS s, SYSDATE AS d, TO_CLOB('x') AS c, HEXTORAW('00') AS r FROM dual")
	if r != nil {
		var tp2 []string
		for _, c := range r.Columns {
			tp2 = append(tp2, c.Name+":"+c.Type)
		}
		rec(t, "tipos_clases_expresiones", "VERIFICADO", strings.Join(tp2, " "))
	}
	// precisión: una suma de NUMBER enormes no pasa por float64
	r, f = h.query("SELECT 12345678901234567890123456789012345678 + 1 AS n FROM dual")
	rec(t, "suma_number_sin_perdida", verdict(f == nil && cell(r, 0, "N") == "12345678901234567890123456789012345679"), fmt.Sprintf("%s %s", cell(r, 0, "N"), fstr(f)))
}

func TestLabLimites(t *testing.T) {
	need(t)
	e := newEnv(t)
	s := e.rdSpec()
	h := e.open(s)
	r, f := h.query("SELECT id FROM secex_owner.big ORDER BY id")
	rec(t, "limite_500_filas", verdict(f == nil && r.RowCount == 500 && r.Truncated && r.TruncatedBy == "max_rows"), fmt.Sprintf("f=%s filas=%d", fstr(f), func() int {
		if r != nil {
			return r.RowCount
		}
		return -1
	}()))
	// max_rows solo puede REDUCIR el límite
	body, f := h.read(OpQuery, map[string]string{"sql": "SELECT id FROM secex_owner.big ORDER BY id", "args": "[]", "max_rows": "7"})
	rec(t, "max_rows_reduce", verdict(f == nil && body.(*Result).RowCount == 7 && body.(*Result).Truncated), fstr(f))
	body, f = h.read(OpQuery, map[string]string{"sql": "SELECT id FROM secex_owner.big ORDER BY id", "args": "[]", "max_rows": "100000"})
	rec(t, "max_rows_no_supera_el_tope", verdict(f == nil && body.(*Result).RowCount == 500), fstr(f))
	// límites por conexión inferiores
	s2 := e.rdSpec()
	s2.Alias = "ora-lim"
	s2.Limits = map[string]any{"max_rows": 3, "max_bytes": 4096}
	h2 := e.open(s2)
	r, f = h2.query("SELECT id FROM secex_owner.big ORDER BY id")
	rec(t, "limite_por_conexion_filas", verdict(f == nil && r.RowCount == 3 && r.Truncated), fstr(f))
	s3 := e.rdSpec()
	s3.Alias = "ora-bytes"
	s3.Limits = map[string]any{"max_bytes": 4096}
	h3 := e.open(s3)
	r, f = h3.query("SELECT id, txt FROM secex_owner.big ORDER BY id")
	rec(t, "limite_de_bytes", verdict(f == nil && r.Truncated && r.TruncatedBy == "max_bytes" && r.RowCount < 40 && r.RowCount > 0), fmt.Sprintf("f=%s filas=%d trunc=%s", fstr(f), func() int {
		if r != nil {
			return r.RowCount
		}
		return -1
	}(), func() string {
		if r != nil {
			return r.TruncatedBy
		}
		return ""
	}()))
	r, f = h.query("SELECT txt FROM secex_owner.big WHERE id <= 400 ORDER BY id")
	rec(t, "limite_1MiB_en_respuesta", verdict(f == nil && r.bytes <= 1<<20), fmt.Sprintf("bytes=%d filas=%d trunc=%v", func() int {
		if r != nil {
			return r.bytes
		}
		return -1
	}(), func() int {
		if r != nil {
			return r.RowCount
		}
		return -1
	}(), r != nil && r.Truncated))
}

func TestLabConsultasLentasYCancelacion(t *testing.T) {
	need(t)
	e := newEnv(t)
	slow := "SELECT COUNT(*) FROM secex_owner.big a, secex_owner.big b, secex_owner.big c"
	// plazo del cliente (2 s) con perfil de 10 s: gana el cliente
	s := e.rdSpec()
	s.Limits = map[string]any{"statement_timeout_ms": 2000}
	h := e.open(s)
	t0 := time.Now()
	_, f := h.query(slow)
	d := time.Since(t0)
	rec(t, "consulta_lenta_plazo_del_cliente", verdict(f != nil && f.Tag == ErrStmtTimeout && d < 4*time.Second), fmt.Sprintf("%s tras %s", fstr(f), d.Round(10*time.Millisecond)))
	// ¿cuánto tarda el SERVIDOR en dejar de ejecutarla tras el plazo del cliente? (la interrupción puede tardar; el tope duro es
	// CPU_PER_CALL del perfil: 10 s)
	stopT0 := time.Now()
	stopped := false
	for time.Since(stopT0) < 20*time.Second {
		act := strings.TrimSpace(adminSQL(t, "select count(*) from v$session where username='SECEX_RD' and status='ACTIVE' and sql_id is not null and type='USER';"))
		if act == "0" {
			stopped = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	rec(t, "consulta_cancelada_deja_de_ejecutarse_en_el_servidor", verdict(stopped && time.Since(stopT0) < 12*time.Second), fmt.Sprintf("el servidor dejó de ejecutarla %s después de que el conector respondiera (tope duro: CPU_PER_CALL=10 s)", time.Since(stopT0).Round(100*time.Millisecond)))
	// perfil de 2 s (CPU_PER_CALL) con plazo del cliente de 10 s: gana Oracle (ORA-02393)
	s2 := e.rdSpec()
	s2.Alias, s2.User = "ora-rd2", "secex_rd2"
	h2 := e.open(s2)
	t0 = time.Now()
	_, f = h2.query(slow)
	d = time.Since(t0)
	rec(t, "consulta_lenta_cpu_per_call_del_servidor", verdict(f != nil && f.Tag == ErrStmtTimeout && d < 6*time.Second), fmt.Sprintf("%s tras %s", fstr(f), d.Round(10*time.Millisecond)))
	// cancelación por contexto del llamante
	h3 := e.open(e.rdSpec())
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	t0 = time.Now()
	_, f = h3.readCtx(ctx, OpQuery, map[string]string{"sql": slow, "args": "[]"})
	d = time.Since(t0)
	rec(t, "cancelacion_del_llamante", verdict(f != nil && d < 800*time.Millisecond+hardGrace+time.Second), fmt.Sprintf("%s tras %s (la cancelación puede tardar segundos en llegar a Oracle; el conector responde en ≤ plazo+%s)", fstr(f), d.Round(10*time.Millisecond), hardGrace))
	// una consulta normal inmediatamente después funciona (sin conexiones colgadas)
	r, f := h3.query("SELECT 1 AS x FROM dual")
	rec(t, "consulta_normal_tras_cancelacion", verdict(f == nil && r.RowCount == 1), fstr(f))
}

func TestLabConexionesSucesivasYConcurrentes(t *testing.T) {
	need(t)
	e := newEnv(t)
	h := e.open(e.rdSpec())
	fails := 0
	var first string
	for i := 0; i < 12; i++ {
		_, f := h.query("SELECT COUNT(*) AS n FROM secex_owner.items")
		if f != nil {
			fails++
			if first == "" {
				first = fstr(f)
			}
		}
	}
	rec(t, "FAST_LOGIN_false_12_conexiones_sucesivas", verdict(fails == 0), fmt.Sprintf("fallos=%d %s", fails, first))
	var wg sync.WaitGroup
	var mu sync.Mutex
	okN, busyN, otherN := 0, 0, 0
	var other []string
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for try := 0; try < 60; try++ {
				_, f := h.query("SELECT COUNT(*) AS n FROM secex_owner.big")
				mu.Lock()
				switch {
				case f == nil:
					okN++
					mu.Unlock()
					return
				case f.Tag == ErrBusy:
					busyN++
					mu.Unlock()
					time.Sleep(60 * time.Millisecond)
					continue
				default:
					otherN++
					other = append(other, fstr(f))
					mu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	rec(t, "FAST_LOGIN_false_16_consultas_concurrentes", verdict(okN == 16 && otherN == 0), fmt.Sprintf("ok=%d reintentos_por_ocupado=%d otros=%d %v", okN, busyN, otherN, other))
}

// adminSQL ejecuta una sentencia como SYSDBA dentro del contenedor del laboratorio (solo para comprobar el estado del servidor).
func adminSQL(t testing.TB, script string) string {
	t.Helper()
	return labSQL(t, script)
}

var _ = connector.Op("")

// RIESGO RESIDUAL medido: el controlador lee un LOB ENTERO antes de que el conector pueda aplicar el límite de bytes.
func TestLabClobGigante(t *testing.T) {
	need(t)
	e := newEnv(t)
	h := e.open(e.rdSpec())
	adminSQL(t, "delete from secex_owner.tipos where id = 7; commit;")
	out := adminSQL(t, `declare c clob; begin dbms_lob.createtemporary(c, true); for i in 1..750 loop dbms_lob.writeappend(c, 4000, rpad('g', 4000, 'g')); end loop; insert into secex_owner.tipos (id, clob_c) values (7, c); commit; end;
/`)
	defer adminSQL(t, "delete from secex_owner.tipos where id = 7; commit;")
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	t0 := time.Now()
	r, f := h.query("SELECT id, clob_c FROM secex_owner.tipos WHERE id = 7")
	d := time.Since(t0)
	runtime.ReadMemStats(&after)
	rec(t, "RIESGO_RESIDUAL_clob_de_3MB_se_lee_entero_antes_del_limite", "RIESGO_RESIDUAL", fmt.Sprintf("setup=%q f=%s truncado=%v por=%s filas=%d tiempo=%s memoria_total_asignada=%d MiB (el límite de 1 MiB se aplica DESPUÉS de leer el LOB; un LOB de cientos de MB consumiría memoria del servicio)",
		strings.TrimSpace(out), fstr(f), r != nil && r.Truncated, func() string {
			if r != nil {
				return r.TruncatedBy
			}
			return ""
		}(), func() int {
			if r != nil {
				return r.RowCount
			}
			return -1
		}(), d.Round(10*time.Millisecond), (after.TotalAlloc-before.TotalAlloc)>>20))
}
