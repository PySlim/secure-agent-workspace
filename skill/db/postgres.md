# PostgreSQL — notas para escribir consultas aceptadas

- Parámetros: `$1…$n` consecutivos; los valores viajan como texto y PostgreSQL infiere el tipo (`WHERE id = $1`); para forzar, `$1::date`.
- Aceptado: `SELECT`, `WITH` (solo lectura), `VALUES`, `TABLE`, `JOIN`, subconsultas, ventanas, `CASE`, `COALESCE`, `CAST`, agregados y funciones puras habituales (`lower`, `upper`, `length`, `substr`, `date_trunc`, `to_char`, `count`, `sum`, `array_agg`, `jsonb_build_object`, `generate_series`…).
- Rechazado: más de una sentencia, `INSERT/UPDATE/DELETE/MERGE`, DDL, `SET/RESET`, `COPY`, `DO/CALL`, `EXPLAIN`, `FOR UPDATE/SHARE`, `SELECT … INTO`, cadenas con `$$…$$` o `E'…'`, funciones fuera de la lista (`pg_sleep`, `nextval`, `set_config`, `current_setting`, `pg_read_file`…), funciones con esquema (`public.f()`).
- Esquemas: solo los habilitados para la conexión (`db schema list`); el `search_path` es `pg_catalog` + esos esquemas. Califica `esquema.tabla` si hay duda.
- Tipos: `numeric` exacto (sin redondeo), `timestamptz` en UTC, `bytea` en hexadecimal, `jsonb` normalizado por PostgreSQL, `NULL` ≠ cadena vacía.
- Si una consulta tarda demasiado (`statement_timeout`) o espera un bloqueo (`lock_timeout`), acótala o reintenta más tarde.
- `connect_timeout`: no se pudo abrir la conexión a tiempo (red lenta o caída) y **no se ejecutó nada**. No reescribas la consulta ni la migración por eso: reintenta más tarde y, si persiste, avisa al usuario.
- Escrituras: solo `db change prepare` (JSON estructurado, tabla con clave primaria, `expected_rows` ≤ 100); la credencial de escritura es otra y solo la usa el sistema tras la aprobación de un operador. Una conexión de **producción** nunca admite escrituras.
