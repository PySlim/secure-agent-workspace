package postgres

// ESCRITURAS ESTRUCTURADAS APROBADAS (F4): preparar, ejecutar y verificar INSERT/UPDATE/DELETE.
//
// Este es el ÚNICO lugar donde se usa la credencial de ESCRITURA, y solo con (a) una operación preparada y revisada,
// (b) aprobada por un humano y (c) ejecutada UNA vez por el núcleo (dbops.Begin). La credencial de lectura nunca se
// usa aquí y la de escritura nunca se usa en las lecturas del agente.
//
// Garantías y LÍMITES (documentados, no absolutos):
//   - una transacción PostgreSQL contiene los efectos DENTRO de la base (incluidos triggers); NO deshace efectos externos
//     (secuencias consumidas, NOTIFY entregados, llamadas de red de funciones, extensiones). Por eso el rol de escritura debe
//     ser de mínimo privilegio y las tablas con triggers se muestran al aprobador;
//   - nunca se ejecuta DML «de ensayo»: la preparación solo LEE (transacción de solo lectura);
//   - COMMIT solo si se cumple TODO: destino verificado, estructura de la tabla igual a la revisada, filas bloqueadas con
//     la misma huella que la instantánea aprobada, y filas afectadas == esperadas; si no, ROLLBACK;
//   - si la conexión se pierde DURANTE el COMMIT el resultado es INCIERTO (indeterminate): no se reintenta nunca y se
//     concilia con evidencia verificable (Verify) o con declaración del operador.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
)

// Códigos de resultado de escrituras.
const (
	CodeRowsMismatch    = "rows_mismatch"
	CodeTargetChanged   = "target_changed"
	CodeSnapshotChanged = "snapshot_changed"
	CodeCommitUnknown   = "commit_outcome_unknown"
	CodeCommitRolled    = "commit_rolled_back"
	ErrWriteNotAllowed  = "write_not_allowed"
	ErrWriteRole        = "role_not_write_restricted"
)

func (c *Connector) writeConn(t connector.Target) (connections.Connection, *connector.Failure) {
	conn, ok := c.cat.ByID(t.ID)
	switch {
	case !ok || conn.Engine != connections.Postgres || !conn.Enabled:
		return conn, fail(403, "not_authorized", "la identidad no tiene permiso para esta conexión y operación")
	case conn.Environment == connections.EnvProd:
		return conn, fail(403, "production_writes_forbidden", "v0.3.0 no admite escrituras en conexiones de producción")
	case !conn.CanWrite():
		return conn, fail(403, "write_not_configured", "la conexión no tiene credencial de escritura: no existe capacidad de escritura")
	}
	return conn, nil
}

// Classify interpreta una solicitud de escritura (sin efectos).
func (c *Connector) Classify(raw []byte) (connector.Op, *connector.Failure) {
	if _, err := ParseSpec(raw, MaxChangeRows); err != nil {
		var se *SpecError
		if errors.As(err, &se) {
			return "", fail(400, ErrBadRequest, se.Msg)
		}
		return "", fail(400, ErrBadRequest, "especificación no válida")
	}
	return auth.OpPGChange, nil
}

// ---------- utilidades de lectura de catálogo ----------

type rowsText [][]*string

func fetchAll(ctx context.Context, q pgQuerier, sql string, args ...any) (rowsText, error) {
	all := append([]any{pgx.QueryExecModeExec, pgx.QueryResultFormats{pgx.TextFormatCode}}, args...)
	rows, err := q.Query(ctx, sql, all...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out rowsText
	for rows.Next() {
		raw := rows.RawValues()
		r := make([]*string, len(raw))
		for i, v := range raw {
			if v != nil {
				s := string(v)
				r[i] = &s
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func val(r []*string, i int) string {
	if i < len(r) && r[i] != nil {
		return *r[i]
	}
	return ""
}

// resolveMeta resuelve de forma segura (consultas fijas con parámetros) los metadatos de la tabla.
func resolveMeta(ctx context.Context, q pgQuerier, schema, table string) (TableMeta, error) {
	var m TableMeta
	rs, err := fetchAll(ctx, q, `SELECT c.oid::text, c.relkind::text, c.relhasrules::text, c.relrowsecurity::text
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1::text AND c.relname = $2::text`, schema, table)
	if err != nil {
		return m, err
	}
	if len(rs) != 1 {
		return m, bad("la tabla no existe o no es visible")
	}
	oid, _ := strconv.ParseUint(val(rs[0], 0), 10, 32)
	m.Relid, m.Kind, m.HasRules, m.RLS = uint32(oid), val(rs[0], 1), val(rs[0], 2) == "true", val(rs[0], 3) == "true"
	cols, err := fetchAll(ctx, q, `SELECT a.attnum::text, a.attname::text, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull::text, a.atthasdef::text,
 (a.attgenerated::text <> '')::text, a.attidentity::text, (a.atttypid IN (21, 23, 20))::text
 FROM pg_catalog.pg_attribute a WHERE a.attrelid = $1::oid AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`, strconv.FormatUint(oid, 10))
	if err != nil {
		return m, err
	}
	var fp strings.Builder
	fmt.Fprintf(&fp, "%d|%s|", m.Relid, m.Kind)
	for _, r := range cols {
		n, _ := strconv.Atoi(val(r, 0))
		cm := ColMeta{Num: n, Name: val(r, 1), Type: val(r, 2), NotNull: val(r, 3) == "true", HasDefault: val(r, 4) == "true", Generated: val(r, 5) == "true", Identity: val(r, 6), Integer: val(r, 7) == "true"}
		m.Cols = append(m.Cols, cm)
		fmt.Fprintf(&fp, "%d:%s:%s:%v:%v:%v:%s;", cm.Num, cm.Name, cm.Type, cm.NotNull, cm.HasDefault, cm.Generated, cm.Identity)
	}
	pk, err := fetchAll(ctx, q, `SELECT a.attname::text FROM pg_catalog.pg_index i JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
 WHERE i.indrelid = $1::oid AND i.indisprimary ORDER BY pg_catalog.array_position(i.indkey::int2[], a.attnum)`, strconv.FormatUint(oid, 10))
	if err != nil {
		return m, err
	}
	for _, r := range pk {
		m.PK = append(m.PK, val(r, 0))
	}
	tg, err := fetchAll(ctx, q, `SELECT tgname::text FROM pg_catalog.pg_trigger WHERE tgrelid = $1::oid AND NOT tgisinternal ORDER BY tgname`, strconv.FormatUint(oid, 10))
	if err != nil {
		return m, err
	}
	m.Triggers = []string{}
	for _, r := range tg {
		m.Triggers = append(m.Triggers, val(r, 0))
	}
	fmt.Fprintf(&fp, "pk:%s;rules:%v;rls:%v", strings.Join(m.PK, ","), m.HasRules, m.RLS)
	h := sha256.Sum256([]byte(fp.String()))
	m.Fingerprint = hex.EncodeToString(h[:])
	return m, nil
}

// checkPrivileges comprueba con los permisos NATIVOS del rol de escritura (la defensa principal).
func checkPrivileges(ctx context.Context, q pgQuerier, m TableMeta, s Spec) error {
	rel := strconv.FormatUint(uint64(m.Relid), 10)
	need := func(priv string) error {
		rs, err := fetchAll(ctx, q, `SELECT pg_catalog.has_table_privilege($1::oid, $2::text)::text`, rel, priv)
		if err != nil {
			return err
		}
		if val(rs[0], 0) != "true" {
			return &SpecError{Msg: "el rol de escritura no tiene el privilegio " + priv + " sobre la tabla (los permisos del motor mandan)"}
		}
		return nil
	}
	switch s.Op {
	case OpInsert:
		return need("INSERT")
	case OpUpdate:
		if err := need("SELECT"); err != nil {
			return err
		}
		return need("UPDATE")
	case OpDelete:
		if err := need("SELECT"); err != nil {
			return err
		}
		return need("DELETE")
	}
	return nil
}

// guardWrite verifica destino y rol de escritura dentro de la transacción.
func (c *Connector) guardWrite(ctx context.Context, tx pgx.Tx, conn connections.Connection) *connector.Failure {
	var db, cur, sess string
	var vnum int
	if err := tx.QueryRow(ctx, `SELECT current_database(), current_user, session_user, current_setting('server_version_num')::int`).Scan(&db, &cur, &sess, &vnum); err != nil {
		return c.classify(err)
	}
	user := conn.Write.User
	if db != conn.Database || cur != user || sess != user {
		return fail(502, ErrTargetMismatch, "el servidor no es el destino esperado para esta conexión")
	}
	if vnum < minServerVersion {
		return fail(502, ErrUnsupported, "versión de PostgreSQL no soportada (mínimo 12)")
	}
	if conn.SystemIdentifier != "" {
		var sid string
		if err := tx.QueryRow(ctx, `SELECT system_identifier::text FROM pg_catalog.pg_control_system()`).Scan(&sid); err != nil {
			return fail(502, ErrPinUnverifiable, "no se pudo verificar la huella del servidor (el rol necesita EXECUTE sobre pg_control_system)")
		}
		if sid != conn.SystemIdentifier {
			return fail(502, ErrTargetMismatch, "el servidor no es el destino esperado para esta conexión")
		}
	}
	var super, crole, cdb, repl, byp, srv bool
	err := tx.QueryRow(ctx, `SELECT r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls,
 (pg_catalog.pg_has_role(current_user, 'pg_write_server_files', 'MEMBER') OR pg_catalog.pg_has_role(current_user, 'pg_execute_server_program', 'MEMBER')
  OR pg_catalog.pg_has_role(current_user, 'pg_read_server_files', 'MEMBER') OR pg_catalog.pg_has_role(current_user, 'pg_signal_backend', 'MEMBER'))
 FROM pg_catalog.pg_roles r WHERE r.rolname = current_user`).Scan(&super, &crole, &cdb, &repl, &byp, &srv)
	if err != nil {
		return c.classify(err)
	}
	var why []string
	for n, b := range map[string]bool{"superusuario": super, "createrole": crole, "createdb": cdb, "replication": repl, "bypassrls": byp, "roles de servidor": srv} {
		if b {
			why = append(why, n)
		}
	}
	if len(why) > 0 {
		sort.Strings(why)
		return fail(403, ErrWriteRole, "el usuario técnico de escritura tiene atributos o roles que no corresponden a un rol de escritura restringido ("+strings.Join(why, "; ")+"); corrija el rol en PostgreSQL")
	}
	return nil
}

func wlimits(conn connections.Connection) connections.Limits { return conn.Limits }

// ---------- preparar ----------

// Prepare valida la solicitud y construye el payload canónico. SOLO LEE (transacción de solo lectura): no ejecuta DML.
func (c *Connector) Prepare(ctx context.Context, t connector.Target, key connector.Secret, raw []byte) (connector.Prepared, *connector.Failure) {
	conn, f := c.writeConn(t)
	if f != nil {
		return connector.Prepared{}, f
	}
	lim := wlimits(conn)
	spec, err := ParseSpec(raw, lim.MaxRowsChanged)
	if err != nil {
		return connector.Prepared{}, fail(400, ErrBadRequest, err.Error())
	}
	if !contains(conn.Schemas, spec.Schema) {
		return connector.Prepared{}, fail(403, ErrSchemaDenied, "el esquema no está entre los habilitados para esta conexión")
	}
	release, ok := c.acquire(conn.ID)
	if !ok {
		return connector.Prepared{}, fail(429, ErrBusy, "demasiadas operaciones simultáneas sobre esta conexión")
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(lim.StatementTimeoutMs)*time.Millisecond*3+connectTimeout+5*time.Second)
	defer cancel()
	pc, f := c.connectAs(ctx, conn, conn.Write.User, false, key, lim)
	if f != nil {
		return connector.Prepared{}, f
	}
	defer func() {
		cc, cf := context.WithTimeout(context.Background(), 2*time.Second)
		defer cf()
		_ = pc.Close(cc)
	}()
	// la PREPARACIÓN es de solo lectura aunque la credencial sea la de escritura
	tx, err := pc.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return connector.Prepared{}, c.classify(err)
	}
	defer func() {
		cc, cf := context.WithTimeout(context.Background(), 2*time.Second)
		defer cf()
		_ = tx.Rollback(cc)
	}()
	if f := c.guardWrite(ctx, tx, conn); f != nil {
		return connector.Prepared{}, f
	}
	meta, err := resolveMeta(ctx, tx, spec.Schema, spec.Table)
	if err != nil {
		return connector.Prepared{}, c.specOrClassify(err)
	}
	if err := spec.CheckAgainst(meta); err != nil {
		return connector.Prepared{}, fail(400, ErrBadRequest, err.Error())
	}
	if err := checkPrivileges(ctx, tx, meta, spec); err != nil {
		var se *SpecError
		if errors.As(err, &se) {
			return connector.Prepared{}, fail(403, "permission_denied", se.Msg)
		}
		return connector.Prepared{}, c.classify(err)
	}
	p := Payload{V: SpecVersion, Spec: spec, Target: meta,
		Limits: PLimits{MaxRowsChanged: lim.MaxRowsChanged, StatementTimeoutMs: lim.StatementTimeoutMs, LockTimeoutMs: lim.LockTimeoutMs},
		Dest:   Dest{Database: conn.Database, SystemIdentifier: conn.SystemIdentifier}}
	if spec.Op != OpInsert {
		snap, f := c.takeSnapshot(ctx, tx, spec, meta, false)
		if f != nil {
			return connector.Prepared{}, f
		}
		if snap.Count != spec.ExpectedRows {
			return connector.Prepared{}, fail(409, CodeRowsMismatch, fmt.Sprintf("la vista previa (consulta de lectura, no es una garantía) encuentra %d fila(s) y se esperaban %d", snap.Count, spec.ExpectedRows))
		}
		p.Snapshot = snap
	}
	return connector.Prepared{Kind: spec.Op, Body: p.Canonical(), EquivName: spec.Schema + "." + spec.Table}, nil
}

func (c *Connector) specOrClassify(err error) *connector.Failure {
	var se *SpecError
	if errors.As(err, &se) {
		return fail(400, ErrBadRequest, se.Msg)
	}
	return c.classify(err)
}

// takeSnapshot fija (o vuelve a comprobar, con lock=true) las filas afectadas: cuenta, huella y claves primarias.
func (c *Connector) takeSnapshot(ctx context.Context, q pgQuerier, s Spec, m TableMeta, lock bool) (*Snapshot, *connector.Failure) {
	sql, args := s.SnapshotSQL(m.PK, lock)
	rs, err := fetchAll(ctx, q, sql, args...)
	if err != nil {
		return nil, c.classify(err)
	}
	if len(rs) != 1 {
		return nil, fail(502, "database_error", "respuesta inesperada de la instantánea")
	}
	n, _ := strconv.Atoi(val(rs[0], 0))
	snap := &Snapshot{Count: n, SHA256: val(rs[0], 1), PKs: [][]string{}}
	if n > 0 && n <= MaxChangeRows {
		psql, pargs := s.PKListSQL(m.PK, s.ExpectedRows)
		pk, err := fetchAll(ctx, q, psql, pargs...)
		if err != nil {
			return nil, c.classify(err)
		}
		for _, r := range pk {
			row := make([]string, len(m.PK))
			for i := range m.PK {
				row[i] = val(r, i)
			}
			snap.PKs = append(snap.PKs, row)
			if len(s.Increment) > 0 {
				bf := make([]string, len(s.Increment))
				for i := range s.Increment {
					bf[i] = val(r, len(m.PK)+i)
				}
				snap.Before = append(snap.Before, bf)
			}
		}
	}
	return snap, nil
}

// ---------- ejecutar ----------

func (c *Connector) failed(code string) connector.Outcome {
	return connector.Outcome{Result: connector.Failed, Code: code}
}

// Execute ejecuta EXACTAMENTE lo aprobado. Una sola vez (lo garantiza el núcleo). ROLLBACK ante cualquier discrepancia.
func (c *Connector) Execute(ctx context.Context, t connector.Target, key connector.Secret, a connector.Approved) connector.Outcome {
	if a.Kind == KindMigration {
		return c.executeMigration(ctx, t, key, a)
	}
	conn, f := c.writeConn(t)
	if f != nil {
		return c.failed(f.Tag)
	}
	p, err := ParsePayload(a.Body)
	if err != nil {
		return c.failed("invalid_payload")
	}
	lim := wlimits(conn)
	// los límites vigentes pueden ser MÁS estrictos que los de la preparación; nunca más amplios
	if p.Spec.ExpectedRows > lim.MaxRowsChanged || p.Limits.MaxRowsChanged < p.Spec.ExpectedRows {
		return c.failed("limit_exceeded")
	}
	if p.Limits.StatementTimeoutMs < lim.StatementTimeoutMs {
		lim.StatementTimeoutMs = p.Limits.StatementTimeoutMs
	}
	if p.Limits.LockTimeoutMs < lim.LockTimeoutMs {
		lim.LockTimeoutMs = p.Limits.LockTimeoutMs
	}
	if p.Dest.Database != conn.Database || p.Dest.SystemIdentifier != conn.SystemIdentifier {
		return c.failed(ErrTargetMismatch) // el destino de la conexión cambió desde que se preparó
	}
	if !contains(conn.Schemas, p.Spec.Schema) {
		return c.failed(ErrSchemaDenied)
	}
	release, ok := c.acquire(conn.ID)
	if !ok {
		return c.failed(ErrBusy)
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(lim.StatementTimeoutMs)*time.Millisecond*4+connectTimeout+10*time.Second)
	defer cancel()
	pc, f := c.connectAs(ctx, conn, conn.Write.User, false, key, lim)
	if f != nil {
		return c.failed(f.Tag)
	}
	defer func() {
		cc, cf := context.WithTimeout(context.Background(), 2*time.Second)
		defer cf()
		_ = pc.Close(cc)
	}()
	tx, err := pc.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return c.failed(c.classify(err).Tag)
	}
	committed := false
	defer func() {
		if !committed {
			cc, cf := context.WithTimeout(context.Background(), 2*time.Second)
			defer cf()
			_ = tx.Rollback(cc) // ROLLBACK ante cualquier salida sin COMMIT
		}
	}()
	if f := c.guardWrite(ctx, tx, conn); f != nil {
		return c.failed(f.Tag)
	}
	// la estructura de la tabla debe ser EXACTAMENTE la revisada
	meta, err := resolveMeta(ctx, tx, p.Spec.Schema, p.Spec.Table)
	if err != nil {
		return c.failed(c.specOrClassify(err).Tag)
	}
	if meta.Fingerprint != p.Target.Fingerprint || meta.Relid != p.Target.Relid {
		return connector.Outcome{Result: connector.Stale, Code: CodeTargetChanged}
	}
	if err := p.Spec.CheckAgainst(meta); err != nil {
		return c.failed(ErrBadRequest)
	}
	if err := checkPrivileges(ctx, tx, meta, p.Spec); err != nil {
		return c.failed("permission_denied")
	}
	// las filas afectadas deben ser las mismas que revisó el aprobador (se BLOQUEAN para que no cambien hasta el COMMIT)
	if p.Spec.Op != OpInsert {
		snap, f := c.takeSnapshot(ctx, tx, p.Spec, meta, true)
		if f != nil {
			return c.failed(f.Tag)
		}
		if p.Snapshot == nil || snap.Count != p.Snapshot.Count || snap.SHA256 != p.Snapshot.SHA256 {
			return connector.Outcome{Result: connector.Stale, Code: CodeSnapshotChanged}
		}
	}
	sql, args, err := p.Spec.BuildDML()
	if err != nil {
		return c.failed("invalid_payload")
	}
	rows, err := tx.Query(ctx, sql, append([]any{pgx.QueryExecModeExec}, args...)...) // protocolo extendido, una sentencia
	if err != nil {
		return c.failed(c.classify(err).Tag)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return c.failed(c.classify(err).Tag)
	}
	affected := int(rows.CommandTag().RowsAffected())
	if affected != p.Spec.ExpectedRows {
		return connector.Outcome{Result: connector.Failed, Code: CodeRowsMismatch, ResultID: affected}
	}
	// COMMIT: solo aquí el resultado puede ser incierto
	if err := tx.Commit(ctx); err != nil {
		committed = true // el estado de la transacción ya no es controlable desde aquí
		var pe *pgconn.PgError
		switch {
		case errors.Is(err, pgx.ErrTxCommitRollback):
			return c.failed(CodeCommitRolled)
		case errors.As(err, &pe):
			return c.failed(c.classify(err).Tag) // el servidor respondió: se revirtió
		default:
			return connector.Outcome{Result: connector.Indeterminate, Code: CodeCommitUnknown, ResultID: affected}
		}
	}
	committed = true
	return connector.Outcome{Result: connector.Executed, ResultID: affected}
}

// ---------- verificar (conciliación) ----------

// Verify comprueba con CONSULTAS DE LECTURA (transacción de solo lectura) qué ocurrió con una operación incierta.
// Solo concluye cuando la evidencia es inequívoca; si no, «inconclusive» (decide el operador).
func (c *Connector) Verify(ctx context.Context, t connector.Target, key connector.Secret, e connector.Evidence) (connector.Proof, error) {
	if e.Kind == KindMigration { // un script arbitrario no tiene una huella verificable: decide el operador
		return connector.Proof{State: connector.ProofInconclusive, Note: "una migración no se puede verificar automáticamente; compruebe el esquema y declare el resultado"}, nil
	}
	conn, f := c.writeConn(t)
	if f != nil {
		return connector.Proof{}, errors.New(f.Tag)
	}
	p, err := ParsePayload(e.Body)
	if err != nil {
		return connector.Proof{}, errors.New("payload ilegible")
	}
	lim := wlimits(conn)
	ctx, cancel := context.WithTimeout(ctx, time.Duration(lim.StatementTimeoutMs)*time.Millisecond*3+connectTimeout+5*time.Second)
	defer cancel()
	pc, f := c.connectAs(ctx, conn, conn.Write.User, false, key, lim)
	if f != nil {
		return connector.Proof{}, errors.New(f.Tag)
	}
	defer func() {
		cc, cf := context.WithTimeout(context.Background(), 2*time.Second)
		defer cf()
		_ = pc.Close(cc)
	}()
	tx, err := pc.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return connector.Proof{}, err
	}
	defer func() {
		cc, cf := context.WithTimeout(context.Background(), 2*time.Second)
		defer cf()
		_ = tx.Rollback(cc)
	}()
	if f := c.guardWrite(ctx, tx, conn); f != nil {
		return connector.Proof{}, errors.New(f.Tag)
	}
	meta, err := resolveMeta(ctx, tx, p.Spec.Schema, p.Spec.Table)
	if err != nil {
		return connector.Proof{}, err
	}
	if meta.Fingerprint != p.Target.Fingerprint {
		return connector.Proof{State: connector.ProofInconclusive, Note: "la estructura de la tabla cambió desde la preparación"}, nil
	}
	switch p.Spec.Op {
	case OpInsert:
		return c.verifyInsert(ctx, tx, p)
	case OpUpdate:
		return c.verifyChange(ctx, tx, p, false)
	default:
		return c.verifyChange(ctx, tx, p, true)
	}
}

func pkPred(pk []string, tuple []string, b *builder) string {
	parts := make([]string, len(pk))
	for i, c := range pk {
		parts[i] = q(c) + " = " + b.param(tuple[i])
	}
	return "(" + strings.Join(parts, " AND ") + ")"
}

func (c *Connector) verifyInsert(ctx context.Context, tx pgx.Tx, p Payload) (connector.Proof, error) {
	exact, existing := 0, 0
	cols := sortedKeys(p.Spec.Rows[0])
	for _, row := range p.Spec.Rows {
		b := &builder{}
		tuple := make([]string, len(p.Target.PK))
		for i, k := range p.Target.PK {
			tuple[i], _ = valueText(row[k]).(string)
		}
		pred := pkPred(p.Target.PK, tuple, b)
		var match []string
		for _, col := range cols {
			match = append(match, q(col)+" IS NOT DISTINCT FROM "+b.param(row[col]))
		}
		sql := "SELECT count(*)::text, (count(*) FILTER (WHERE " + strings.Join(match, " AND ") + "))::text FROM " + q(p.Spec.Schema) + "." + q(p.Spec.Table) + " WHERE " + pred
		rs, err := fetchAll(ctx, tx, sql, b.args...)
		if err != nil {
			return connector.Proof{}, err
		}
		n, _ := strconv.Atoi(val(rs[0], 0))
		m, _ := strconv.Atoi(val(rs[0], 1))
		existing += n
		exact += m
	}
	switch {
	case exact == len(p.Spec.Rows):
		return connector.Proof{State: connector.ProofApplied, Note: "todas las filas con esas claves existen con los valores aprobados"}, nil
	case existing == 0:
		return connector.Proof{State: connector.ProofNotApplied, Note: "no existe ninguna fila con las claves aprobadas"}, nil
	}
	return connector.Proof{State: connector.ProofInconclusive, Note: "existen filas con esas claves pero no coinciden con lo aprobado (¿otra escritura?)"}, nil
}

func (c *Connector) verifyChange(ctx context.Context, tx pgx.Tx, p Payload, isDelete bool) (connector.Proof, error) {
	if p.Snapshot == nil || len(p.Snapshot.PKs) != p.Snapshot.Count {
		return connector.Proof{State: connector.ProofInconclusive, Note: "la instantánea aprobada no contiene las claves de las filas"}, nil
	}
	b := &builder{}
	var ors []string
	for _, t := range p.Snapshot.PKs {
		ors = append(ors, pkPred(p.Target.PK, t, b))
	}
	where := strings.Join(ors, " OR ")
	tbl := q(p.Spec.Schema) + "." + q(p.Spec.Table)
	ord := orderBy("l", p.Target.PK)
	// huella actual de ESAS filas (si no existen, count=0)
	hsql := "WITH l AS (SELECT * FROM " + tbl + " WHERE " + where + " ORDER BY " + orderBy("", p.Target.PK) + ") SELECT count(*)::text, md5(coalesce(string_agg(l::text, E'\\n' ORDER BY " + ord + "), '')) FROM l"
	rs, err := fetchAll(ctx, tx, hsql, b.args...)
	if err != nil {
		return connector.Proof{}, err
	}
	n, _ := strconv.Atoi(val(rs[0], 0))
	sha := val(rs[0], 1)
	unchanged := n == p.Snapshot.Count && sha == p.Snapshot.SHA256
	if isDelete {
		switch {
		case n == 0:
			return connector.Proof{State: connector.ProofApplied, Note: "las filas aprobadas ya no existen"}, nil
		case unchanged:
			return connector.Proof{State: connector.ProofNotApplied, Note: "las filas existen exactamente como se revisaron"}, nil
		}
		return connector.Proof{State: connector.ProofInconclusive, Note: "algunas filas existen y han cambiado respecto a lo revisado"}, nil
	}
	if unchanged {
		return connector.Proof{State: connector.ProofNotApplied, Note: "las filas existen exactamente como se revisaron"}, nil
	}
	if len(p.Spec.Increment) > 0 && len(p.Snapshot.Before) != len(p.Snapshot.PKs) {
		return connector.Proof{State: connector.ProofInconclusive, Note: "la instantánea no conserva los valores previos de «increment»"}, nil
	}
	b2 := &builder{}
	var rowOr []string
	for i, t := range p.Snapshot.PKs {
		cond := pkPred(p.Target.PK, t, b2)
		for k, col := range p.Spec.Increment {
			cond += " AND " + q(col) + "::bigint = " + b2.param(p.Snapshot.Before[i][k]) + "::bigint + 1"
		}
		rowOr = append(rowOr, "("+cond+")")
	}
	var match []string
	for _, col := range sortedKeys(p.Spec.Set) {
		match = append(match, q(col)+" IS NOT DISTINCT FROM "+b2.param(p.Spec.Set[col]))
	}
	match = append(match, "("+strings.Join(rowOr, " OR ")+")")
	var ors2 []string
	for _, t := range p.Snapshot.PKs {
		ors2 = append(ors2, pkPred(p.Target.PK, t, b2))
	}
	msql := "SELECT count(*)::text, (count(*) FILTER (WHERE " + strings.Join(match, " AND ") + "))::text FROM " + tbl + " WHERE " + strings.Join(ors2, " OR ")
	ms, err := fetchAll(ctx, tx, msql, b2.args...)
	if err != nil {
		return connector.Proof{}, err
	}
	total, _ := strconv.Atoi(val(ms[0], 0))
	exact, _ := strconv.Atoi(val(ms[0], 1))
	if total == p.Snapshot.Count && exact == total {
		return connector.Proof{State: connector.ProofApplied, Note: "todas las filas aprobadas tienen los valores aprobados"}, nil
	}
	return connector.Proof{State: connector.ProofInconclusive, Note: "las filas cambiaron pero no coinciden por completo con los valores aprobados (¿otra escritura?)"}, nil
}
