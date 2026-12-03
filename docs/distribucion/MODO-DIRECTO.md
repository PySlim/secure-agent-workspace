# Modo directo: agente en la sesión habitual del usuario (SECEX-IDENTITY-001)

**Qué resuelve.** Que Claude Code use `secure-exec` desde la sesión habitual de un usuario existente (en adelante `USUARIO`, con uid `UID`) sin abrir una sesión con `claude-worker`.

**Qué NO resuelve.** Si ese usuario pertenece a `wheel`, `docker` o tiene sudo, un agente comprometido puede elevar privilegios y saltarse la aprobación (riesgo R1, `docs/SECURITY-MODEL.md`). En este modo la aprobación humana y la auditoría protegen frente a errores y operaciones accidentales; **no son una frontera de seguridad fuerte**. El modo aislado (`claude-worker`) sigue siendo el predeterminado y no cambia.

## 0. Requisitos
- Secure Executor ≥ 0.3.0-rc3 instalado y sano (`sudo secure-executor-ctl doctor`).
- Un `secure-executor-ctl` construido con este cambio. El servicio, `secure-exec` y `secure-exec-admin` **no cambian de comportamiento** (el formato de `policy.json` es el mismo); solo cambia la herramienta administrativa.

## 1. Actualización (sin reinstalar, sin tocar credenciales)
1. Construya el paquete desde el commit con este cambio (`install/dist.sh`, igual que en `BUILD-NOTES.md`) y verifique su `SHA256SUMS`.
2. Respaldo independiente, como root, fuera del alcance del agente:
   `sudo tar -C / -cpf /root/secex-pre-modo-directo.tar etc/secure-executor var/lib/secure-executor && sudo chmod 600 /root/secex-pre-modo-directo.tar`
3. `sudo secure-executor-ctl --dry-run upgrade --src <paquete>/linux-amd64` y revise el plan.
4. `sudo <paquete>/linux-amd64/secure-executor-ctl upgrade --src <paquete>/linux-amd64` — respaldo automático, `check-config` antes de arrancar y rollback automático si falla. Cuentas, conexiones, credenciales y política se conservan byte a byte.
5. `sudo secure-executor-ctl doctor` y `sudo secure-executor-ctl policy show`: deben coincidir con lo previo.

## 2. Registro de la identidad (sin permisos)
Como `USUARIO`, **sin root** (no lee nada protegido):
```bash
secure-executor-ctl change propose register-direct --identity USUARIO --uid UID --accept-no-isolation --out ~/secex-reg.json
```
Como root, en una terminal real:
```bash
sudo secure-executor-ctl change apply --proposal ~/secex-reg.json --restart
```
La revisión muestra la identidad, los grupos privilegiados detectados (`wheel`, `docker`) y el riesgo. Para aplicar hay que escribir `APPLY identity.register-direct USUARIO <hash8> NO-ISOLATION`. El resultado:
- `USUARIO` (uid UID) entra en la política con rol `agent` y **ningún permiso**;
- `USUARIO` se añade **solo** al grupo `secure-exec` (socket del agente). `wheel`, `docker` y los demás grupos no se tocan; nunca se añade a `secure-exec-admin`;
- se escribe `/etc/secure-executor/direct-agents.json` (0600) con el hash de la propuesta;
- auditoría en `/var/backups/secure-executor/connection-admin.log`; respaldo previo en `/var/backups/secure-executor`.

**Cierre la sesión gráfica de `USUARIO` y vuelva a entrar** (o reinicie) para que sus procesos adquieran el grupo `secure-exec`. Comprobación: `id -nG` debe incluir `secure-exec`.

## 3. Permisos, uno a uno (solo lectura)
```bash
secure-executor-ctl change propose grant --alias CONEXION-A --identity USUARIO --ops test,schemas,tables,columns,query --out ~/g1.json
secure-executor-ctl change propose grant --alias CONEXION-B --identity USUARIO --ops test,schemas,tables,columns,query --out ~/g2.json
secure-executor-ctl change propose grant --alias CUENTA-BREVO --identity USUARIO --ops list,get --out ~/g3.json
sudo secure-executor-ctl change apply --proposal ~/g1.json
sudo secure-executor-ctl change apply --proposal ~/g2.json
sudo secure-executor-ctl change apply --proposal ~/g3.json --restart
```
- `change` (pg.change.prepare) **no** se concede salvo que se pida expresamente.
- `create,update` sobre Brevo solo **preparan**; se pueden conceder después si se necesitan (la ejecución sigue exigiendo aprobación de root).
- El agente nunca recibe `operations.approve`.

### 3.1 Escrituras sin aprobación humana (opcional, solo fuera de producción)
Si se quiere que el agente escriba en una conexión de desarrollo, QA o staging **sin** que nadie apruebe cada cambio:
```bash
secure-executor-ctl change propose grant --alias CONEXION-A --identity USUARIO --ops change,auto --out ~/g-auto.json
sudo secure-executor-ctl change apply --proposal ~/g-auto.json --restart     # la revisión lo advierte: «SIN APROBACIÓN HUMANA»
```
- `auto` exige `change` (preparar) y una conexión con credencial de escritura. En **producción** se rechaza siempre (al revisar la propuesta, al cargar la política, al preparar y al ejecutar).
- Lo que **sigue vigente**: sin SQL libre ni DDL; una operación por tabla con clave primaria; `expected_rows` exacto (si no coincide no se escribe nada) con el límite de filas de la conexión; auditoría estricta antes de escribir (sin auditoría no hay escritura); uso único; la credencial de escritura nunca llega al agente.
- Lo que **se pierde**: la revisión humana de cada cambio. En modo directo esa revisión nunca fue una frontera fuerte (riesgo R1), pero sí frenaba errores del agente.
- `secure-exec db connections list` muestra `escritura=automática` o `escritura=con-aprobación`; `secure-exec db change prepare` devuelve ya el estado final (`executed`, o el motivo por el que no se escribió).
- Una operación con resultado **indeterminado** sigue requiriendo que un operador la concilie (`secure-exec-admin db-operations reconcile`).
- Para volver a exigir aprobación: `change propose revoke --alias CONEXION-A --identity USUARIO --ops auto`. Revocar `change` retira también `auto`.
- Antes de un rollback del servicio a una versión sin esta función, revoque `auto`: esas versiones rechazan una política que la contenga.

### 3.2 Migraciones (DDL) por el ejecutor (opcional, solo fuera de producción)
```bash
secure-executor-ctl change propose grant --alias CONEXION-A --identity USUARIO --ops migrate --out ~/g-mig.json               # con aprobación
secure-executor-ctl change propose grant --alias CONEXION-A --identity USUARIO --ops migrate,migrate-auto --out ~/g-mig.json  # automáticas
sudo secure-executor-ctl change apply --proposal ~/g-mig.json --restart
```
- El agente envía un script SQL (`secure-exec db migration prepare --connection CONEXION-A --file m.sql`) que se ejecuta **en una transacción** con la credencial de escritura: se aplica entero o no se aplica nada. Solo puede hacer lo que ese rol de PostgreSQL pueda hacer (normalmente: alterar las tablas de las que es propietario o miembro del rol propietario).
- Se rechazan antes de tocar la base: control de transacciones, `VACUUM`, `… CONCURRENTLY`, roles, bases, tablespaces, `ALTER SYSTEM`, `SET ROLE` y demás `SET` (salvo `search_path`/`constraints`), `GRANT/REVOKE` de pertenencia a roles, `COPY`, metacomandos de psql y caracteres que puedan ocultar texto. **No** se inspecciona el SQL dinámico dentro de bloques `DO` o funciones: el límite real es el rol de escritura (que el ejecutor exige sin superusuario, CREATEROLE, CREATEDB, REPLICATION, BYPASSRLS ni roles de servidor).
- Con `migrate` (sin `-auto`) el aprobador ve el **SQL completo** en `secure-exec-admin db-operations show|approve`.
- Con `migrate-auto`, un error del agente puede alterar o borrar tablas de esa base sin revisión: concédalo solo donde eso sea aceptable (QA con datos reconstruibles) y conserve respaldos.
- Una migración indeterminada (conexión perdida durante el COMMIT) no se puede verificar automáticamente: el operador comprueba el esquema y concilia con `--attest`.

## 4. Verificación (como `USUARIO`, en una sesión nueva)
```bash
secure-exec db test --connection CONEXION-A
secure-exec db test --connection CONEXION-B
sudo secure-executor-ctl policy show
sudo secure-executor-ctl agent-access status      # USUARIO aparece como [MODO DIRECTO: sin aislamiento]
sudo secure-executor-ctl doctor                   # D14 = WARN para USUARIO (esperado), nunca OK; claude-worker sigue en OK
sudo -u claude-worker secure-exec db test --connection CONEXION-A   # el modo aislado sigue funcionando
```

## 5. Reversión
**Retirada ordinaria** (deja todo lo demás intacto):
```bash
secure-executor-ctl change propose revoke-direct --identity USUARIO --out ~/secex-rev.json
sudo secure-executor-ctl change apply --proposal ~/secex-rev.json --restart
```
Retira la identidad, todos sus permisos de cuentas y conexiones y su pertenencia a `secure-exec`. Se niega mientras `USUARIO` tenga operaciones pendientes vigentes, en ejecución o indeterminadas sin conciliar. Los procesos ya abiertos conservan el grupo hasta cerrar sesión, pero el servicio los rechaza por UID (`identity_unknown`) desde el reinicio.

**Volver al ctl anterior:** `sudo secure-executor-ctl rollback --list` y `sudo secure-executor-ctl rollback --backup <ID del respaldo previo al upgrade>`. Haga antes la retirada ordinaria: un rollback de configuración a un respaldo previo al registro deja `direct-agents.json` como «huérfano» (doctor lo marca D36 WARN; no da acceso) y no retira el grupo `secure-exec` de `USUARIO` (`sudo gpasswd -d USUARIO secure-exec`).

**Último recurso:** restaurar el respaldo independiente del paso 1.2.

## Efectos colaterales conocidos
- `agent-access revoke|grant` actúa sobre **todas** las identidades de agente, incluida `USUARIO`.
- Un rollback hacia v0.1 exige que no haya procesos de agentes con el grupo del socket: con `USUARIO` registrado eso incluye la sesión gráfica de `USUARIO` (debe cerrarse). Es el comportamiento seguro.
- `doctor` deja de emitir D15 («¿es una cuenta personal?») para identidades directas registradas: su situación se informa en D14.
