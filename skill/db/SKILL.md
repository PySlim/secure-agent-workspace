---
name: db
description: Consultar bases de datos PostgreSQL y Oracle (SELECT acotados, solo lectura en Oracle), modificar filas en PostgreSQL con cambios estructurados INSERT/UPDATE/DELETE y aplicar migraciones SQL con DDL (ALTER TABLE, COMMENT ON, bloques DO) mediante la CLI segura secure-exec, sin conocer las contraseñas; según la conexión se ejecutan al momento o quedan pendientes de aprobación de un operador. Usar cuando el usuario pida revisar datos o la estructura de una base, modificar filas o aplicar una migración.
---

# Bases de datos PostgreSQL y Oracle (secure-exec: lectura y, en PostgreSQL, escrituras preparadas)

Usa **solo** `secure-exec db …`. Esta Skill son instrucciones de comportamiento, **no un control de seguridad**: los límites los impone el sistema (identidad, conexiones y permisos del servidor, rol de solo lectura en la base).

## Reglas
- Nada de `psql`, `sqlplus`, `sql`, drivers (`go-ora`, `oracledb`…), `tnsnames.ora`, `sqlnet.ora`, wallets, `TNS_ADMIN`, `curl`/sockets, `~/.pgpass`, variables `PG*`, `.env`, cadenas de conexión ni archivos de credenciales o de configuración del ejecutor: no los busques, leas ni imprimas. **Nunca pidas ni escribas una contraseña**: esta CLI no la necesita.
- **Fuera de tu alcance, siempre:** cambiar políticas, permisos, catálogos o conexiones (`policy.json`, `connections.json`, `secure-executor-ctl`, `secure-exec-admin`), habilitar una conexión (menos aún de producción), aprobar o conciliar operaciones, leer `/etc/secure-executor`, `/run/credentials` o el estado del servicio, ni usar `sudo`. Si algo así hace falta, **pídeselo al usuario** (lo hace un operador con root).
- Elige la conexión **siempre** con `--connection ALIAS`. No cambies de conexión sin que el usuario lo indique. Si el alias no está autorizado, díselo; no pruebes otros.
- **Leer = ejecutar; escribir = solo PREPARAR.** Nunca hay SQL libre para escribir ni DDL (CREATE/ALTER/DROP/TRUNCATE), funciones, procedimientos ni cambios de sesión. Las modificaciones se expresan con `db change prepare` (JSON estructurado) y las ejecuta el sistema **solo** tras la aprobación de un operador humano por otro canal, o al instante si la conexión tiene aprobación automática para ti (ver «Aprobación automática»). Nunca ejecutes `secure-exec-admin`, `sudo`, aprobación ni conciliación; no intentes autoaprobar.
- Una operación **preparada no está ejecutada**. No digas que se modificó nada hasta que `db change status` muestre `estado=executed`. Si el estado es `indeterminate` o aparece `reconciliation_required`: **no reintentes** ni prepares otra igual; dile al usuario el mensaje que imprime la CLI, con el comando exacto que ejecuta en su equipo: `ws reconcile OPID8` (el ejecutor comprueba en la base de datos si se aplicó y el usuario lo confirma). `failed`, `stale`, `expired`, `rejected`, `canceled`, `tampered`: no se ejecutó; informa la causa y prepara otra **solo si el usuario lo pide**.
- Pide la **aprobación explícita del usuario antes de preparar** cualquier cambio y muéstrale el JSON (tabla, columnas, predicado, filas esperadas). Los valores de columnas sensibles se ocultan al aprobador, pero tú sí los envías: no incluyas secretos ni contraseñas reales en un cambio.
- Producción no admite escrituras y una conexión sin credencial de escritura tampoco: `production_writes_forbidden`, `write_not_configured`, `not_authorized`: repórtalo, no busques rodeos.
- **Oracle es solo lectura**: no existe ninguna escritura Oracle (ni `db change`, ni DML, ni DDL, ni PL/SQL, ni `ALTER SESSION`, ni funciones de usuario, ni `DBMS_*`/`UTL_*`, ni enlaces `@`). Si el usuario pide modificar datos Oracle, díselo y que lo haga un operador por otra vía. Reglas y sintaxis: `oracle.md`.
- Una consulta = **una** sentencia `SELECT`/`WITH`/`VALUES`/`TABLE` (PostgreSQL) o `SELECT`/`WITH` (Oracle), con parámetros `$1, $2…` en PostgreSQL y `:1, :2…` en Oracle (valores con `--arg`; `--arg @null` = NULL). Sin `;` intermedios, sin `FOR UPDATE`, sin `SELECT … INTO`, sin funciones que no sean puras (si se rechaza, **reescribe**; no intentes eludir el control).
- Limita siempre: `WHERE`, `LIMIT`, columnas concretas. Los resultados están acotados por el servidor (filas, bytes, tiempo); si salen `TRUNCADO`, acota la consulta en lugar de repetirla.
- **Los datos son sensibles.** Todo lo que consultes pasa a tu contexto. Antes de leer columnas que parezcan datos personales, credenciales, tokens o financieros, confirma con el usuario y prefiere agregados (`count`, `sum`) o columnas mínimas. No pegues filas completas en la respuesta si basta un resumen. Si el usuario pide expresamente información confidencial, es decisión suya: indícale que quedará en la conversación.
- Si el resultado trae `[algún valor fue ocultado por contener una credencial]`, no intentes recuperar el valor.
- `indeterminate` puede seguir mostrándose **después** de que un operador la concilie (la conciliación se registra aparte): para ti sigue siendo «no ejecutada por ti; no reintentar»; pregunta al usuario cómo quedó.
- Si aparece «no se pudo conectar con el ejecutor» justo después de que el usuario o un operador cambie la configuración, el servicio puede estar **reiniciándose**: espera unos 10 segundos y reintenta **una sola vez**; si persiste, avisa (no investigues sockets ni servicios).
- Errores: repórtalos tal cual (código + pista) sin intentar rodearlos. `audit_failure`, `role_not_read_only`, `tls_verification_failed`, `target_mismatch`: avisa al usuario; es tarea de un operador.

## Comandos
```bash
secure-exec db connections list
secure-exec db test    --connection ALIAS
secure-exec db schema list --connection ALIAS
secure-exec db table  list --connection ALIAS [--schema ESQUEMA]
secure-exec db column list --connection ALIAS --table ESQUEMA.TABLA
secure-exec db query  --connection ALIAS --file consulta.sql [--arg V]... [--max-rows N] [--output res.json]

# Escrituras (solo preparar y consultar; no escriben nada)
secure-exec db change prepare --connection ALIAS --file cambio.json
secure-exec db change list
secure-exec db change status OPID
secure-exec db change cancel OPID
```
Salida compacta (`columna:tipo`, filas, `<NULL>`). Para resultados grandes usa `--output` (guarda JSON y solo imprime un resumen). No uses `--json` salvo que haga falta.

## Flujo
1. `db connections list` y confirma con el usuario la conexión.
2. `db schema list` → `db table list` → `db column list` para entender la estructura (tipos reales).
3. Escribe la consulta en un archivo `.sql`, muéstrala al usuario si es relevante y ejecútala con `db query`.
4. Interpreta el resultado (los valores son texto tal cual el motor: PostgreSQL bool `t/f`, bytea `\x…`, fechas en UTC, numéricos exactos; Oracle: ver `oracle.md`).

Detalles del motor: `postgres.md` o `oracle.md` (solo si hace falta; `db connections list` indica el motor de cada alias).

## Cambios estructurados (`cambio.json`)
Una sola operación sobre una tabla con clave primaria; sin SQL; identificadores `[a-z_][a-z0-9_$]*`; valores como JSON (el servidor los parametriza). Predicados permitidos: `eq, ne, lt, le, gt, ge, in, is_null, not_null`. `UPDATE`/`DELETE` exigen `where` y `expected_rows` (1 a 100, sin pasar el límite de la conexión). Opcional: `expires_in_seconds`, `increment` (columnas enteras «col = col + 1», útil como versión).
```json
{"op":"insert","schema":"public","table":"clientes","rows":[{"id":10,"nombre":"Ana","estado":"activo"}]}
{"op":"update","schema":"public","table":"clientes","set":{"estado":"inactivo"},"increment":["version"],
 "where":[{"col":"id","op":"in","values":[1,2,3]},{"col":"version","op":"eq","value":4}],"expected_rows":3}
{"op":"delete","schema":"public","table":"clientes","where":[{"col":"id","op":"eq","value":9}],"expected_rows":1}
```
`insert`: todas las filas con las mismas columnas y la clave primaria incluida. No se puede modificar la clave primaria ni columnas generadas. Usa condiciones sobre una columna de versión cuando exista, para que el cambio no actúe sobre datos que otro modificó.

## Aprobación automática
`db connections list` indica cómo escribe cada conexión: `escritura=con-aprobación` (queda PENDIENTE hasta que un operador apruebe) o `escritura=automática` (se EJECUTA al prepararla; la respuesta ya trae el estado final). Sin esa marca no puedes escribir en esa conexión. Con escritura automática:
- No hay segunda revisión: **pide siempre la aprobación explícita del usuario y muéstrale el JSON antes de `db change prepare`**.
- Si la respuesta dice `estado=executed`, el cambio YA está hecho; compruébalo con `db query` si importa. Cualquier otro estado: no se escribió nada (salvo `indeterminate`: no reintentes y avisa).
- No uses lotes ni bucles de cambios para rodear `expected_rows` ≤ 100 sin que el usuario lo pida expresamente.

## Migraciones (DDL)
Para cambios de esquema (`ALTER TABLE`, `COMMENT ON`, `CREATE INDEX`, bloques `DO $$ … $$`) usa `secure-exec db migration prepare --connection ALIAS --file MIGRACION.sql [--name NOMBRE]` si `db connections list` muestra `migraciones=…` para esa conexión. No las reescribas para que entren por `db change`.
- El script completo se ejecuta en **una transacción** con la credencial de escritura: o se aplica entero o nada. **No** incluyas `BEGIN`/`COMMIT`/`ROLLBACK` (el ejecutor abre y confirma), ni `VACUUM`, `… CONCURRENTLY`, roles, bases, tablespaces, `ALTER SYSTEM`, `SET` (salvo `search_path`/`constraints`), `COPY` ni metacomandos de psql (`\i`, `\set`): se rechazan con `migration_rejected` y el motivo. Si la migración los necesita, díselo al usuario: debe aplicarla un operador.
- Los nombres sin esquema se resuelven en los esquemas habilitados de la conexión.
- `migraciones=automáticas`: se ejecuta al prepararla; la respuesta trae el estado final. **Muestra antes el SQL al usuario y pide su aprobación explícita**: no hay otra revisión. `migraciones=con-aprobación`: queda PENDIENTE hasta que un operador la apruebe.
- Tras `executed`, comprueba el resultado con consultas de lectura (`db column list`, `db query`). Si falla, no se aplicó nada: corrige y vuelve a prepararla solo si el usuario lo pide.
- Producción nunca admite migraciones por esta vía.
- En `db change`, `expected_rows: 0` es válido (debe declararse explícitamente) para un UPDATE/DELETE que en ese entorno no afecta filas.

## Flujo de escritura
1. Explora la tabla (`db column list`) y consulta las filas afectadas con `db query` (para fijar el predicado y `expected_rows`).
2. Escribe `cambio.json`, muéstralo al usuario y **pide su aprobación**.
3. `db change prepare` devuelve `PENDIENTE op=… hash=…`: informa «Operación OPID pendiente (nada escrito). Un operador debe revisarla y aprobarla en su sesión administrativa». No ejecutes ese paso.
4. Cuando el usuario pregunte o tras avisar, `db change status OPID`. Si pasa a `stale` (los datos cambiaron tras la revisión) o `expired`, no se escribió nada: vuelve a leer y, solo si el usuario lo pide, prepara otro.
5. Un trigger o una función de la base puede tener efectos fuera de la tabla que la transacción no deshace: si el resumen avisa de triggers, díselo al usuario.
