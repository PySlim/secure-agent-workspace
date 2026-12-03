# Secure Executor — guía de instalación limpia (prerelease 0.3.0-rcN, linux/amd64)

Secure Executor custodia credenciales (Brevo, PostgreSQL, Oracle solo lectura) y expone al agente una API local por socket Unix: el agente **nunca** recibe las credenciales y las escrituras solo se **preparan**; las ejecuta un humano al aprobarlas.

> **Prerelease.** No es una versión estable ni «lista para producción». Úsela en máquinas de prueba con bases de datos desechables.
> **Requisito de seguridad:** la aprobación humana solo es una barrera si el agente **no** puede escalar a root. El agente se ejecuta como `claude-worker` (sin sudo, sin `docker`, sin grupos privilegiados). Si usted ejecuta el agente con su propio usuario administrador, la aprobación deja de ser una barrera efectiva.

Nombres usados (genéricos): operador humano `operator`, agente `claude-worker`, cuenta `main`, conexión `lab-pg`, base `labdb`.

## 1. Descargar
Obtenga **tres** archivos desde la página de la versión (la URL concreta la publica el mantenedor):
`secure-executor-<VERSION>-linux-amd64.tar.gz`, `secure-executor-<VERSION>-linux-amd64.tar.gz.sha256` y la referencia independiente (`REFERENCE.txt`, o el anuncio de la versión por otro canal) con el SHA-256 del tarball y de `secure-executor-ctl`.

## 2. Verificar el SHA-256
```
sha256sum secure-executor-<VERSION>-linux-amd64.tar.gz      # compare con la referencia publicada por OTRO canal
sha256sum -c secure-executor-<VERSION>-linux-amd64.tar.gz.sha256
```
Si no coincide: **no continúe**. Un `.sha256` descargado del mismo lugar que el tarball no prueba procedencia; la referencia independiente (o una firma, si el mantenedor la publica) sí.

## 3. Dry-run (no cambia nada)
Como root, en un directorio de root:
```
install -d -m 700 /root/secex && tar -xzf secure-executor-<VERSION>-linux-amd64.tar.gz -C /root/secex && cd /root/secex/secure-executor-<VERSION>-linux-amd64
./install.sh --dry-run --expect-sha256 <SHA-256 de secure-executor-ctl de la referencia> --approver operator
```
Debe terminar con `INSTALL_DRYRUN_OK`. Comprueba integridad del paquete (lista exacta de archivos), versión, arquitectura x86_64, plataforma (Ubuntu 24.04 / Manjaro-Arch), systemd, privilegios, rutas destino sin enlaces y que **no** haya una instalación previa (si la hay, se niega).

## 4. Instalar
```
./install.sh --install --expect-sha256 <SHA-256 del ctl> --approver operator
```
Crea las identidades `brevo-svc` (servicio), `claude-worker` (agente) y los grupos `secure-exec` y `secure-exec-admin`; instala los 4 ejecutables, la unidad systemd endurecida y los directorios `0700`. Termina con `INSTALL_OK (configuración inicial pendiente)`: **el servicio queda inactivo a propósito**; no hay cuentas, credenciales ni conectores y el instalador no inventa ninguno. Nada se reinicia.

## 5. Comprobar
```
./install.sh --verify --expect-sha256 <SHA-256 del ctl>
```
Verifica archivos del paquete e instalados (propietario/permisos), `0700` en `/etc/secure-executor`, `0600` en credenciales, que `claude-worker` no tenga grupos privilegiados ni sudo, la unidad (`systemd-analyze verify`) y `secure-executor-ctl doctor`. Mientras la configuración inicial siga pendiente, `doctor` informa fallos esperables y se muestran como AVISO. Resultado final: `VERIFY_OK`.

## 6. Primera cuenta y primer conector
Todo como root en una terminal administrativa **independiente** (nunca desde el agente).
```
# Brevo (opcional): la clave en un archivo 0600 que usted crea; se copia a /etc/secure-executor/credentials y el archivo temporal debe borrarse
secure-executor-ctl account add --alias main --key-file /root/brevo.key --apply
# PostgreSQL desechable de laboratorio (solo en este equipo; NO use una base real)
docker run -d --name secex-lab-pg -e POSTGRES_PASSWORD="$(openssl rand -hex 16)" -e POSTGRES_DB=labdb -p 127.0.0.1:5432:5432 postgres:16
```
Cree en `labdb` dos roles técnicos distintos (lectura y escritura) con `docs/postgres-roles-minimos.sql` (cambie `CAMBIAR` por contraseñas aleatorias y adapte tablas). Después proponga y aplique la conexión (nace **deshabilitada**):
```
secure-executor-ctl connection propose --alias lab-pg --engine postgresql --project demo --env dev --host 127.0.0.1 --port 5432 \
   --database labdb --read-user lab_reader --write-user lab_writer --tls-mode disable --out /root/lab-pg.json   # disable solo en bucle local
secure-executor-ctl connection apply --proposal /root/lab-pg.json      # pide la frase «APPLY lab-pg <hash8>» y las contraseñas sin eco
```
(`config-templates/` trae una propuesta de ejemplo sin secretos; para otros motores/TLS vea `secure-executor-ctl --help`.)

## 7. Permisos para la identidad del agente
Una instalación nueva tiene política **v1** (sin permisos de conexiones). Primero hay que migrarla a v2 (no concede nada), luego habilitar la conexión y conceder permisos. Cada `change apply` muestra la propuesta y pide escribir una frase exacta que `change propose` imprime (p. ej. `APPLY policy.migrate-v2 - <hash8>`, `APPLY connection.enable lab-pg <hash8>`, `APPLY grants.update lab-pg <hash8>`).
```
secure-executor-ctl change propose migrate-v2 --out /root/migrate.json
secure-executor-ctl change apply --proposal /root/migrate.json --restart
secure-executor-ctl change propose enable --alias lab-pg --out /root/enable.json
secure-executor-ctl change apply --proposal /root/enable.json --restart
secure-executor-ctl policy show                                  # identidades vigentes (el agente por omisión es claude-worker)
secure-executor-ctl change propose grant --alias lab-pg --identity claude-worker --ops test,schemas,tables,columns,query,change --out /root/grant.json
secure-executor-ctl change apply --proposal /root/grant.json --restart
systemctl status secure-executor
```
Conceda solo lo necesario (`query` = lectura; `change` = poder **preparar** escrituras). El agente no puede concederse nada.

## 8. Preparar una escritura (como el agente)
```
sudo -u claude-worker -H bash     # sesión del agente (o `secure-executor-ctl print-worker-command`); los archivos de entrada deben ser legibles por claude-worker (p. ej. en /home/claude-worker), no bajo /root
secure-exec db test --connection lab-pg
secure-exec db query --connection lab-pg --file consulta.sql
echo '{"op":"update","schema":"public","table":"w_items","set":{"cantidad":11},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}' > cambio.json
secure-exec db change prepare --connection lab-pg --file cambio.json   # PENDIENTE: no modifica nada
```
Una operación preparada no está ejecutada. El agente no puede aprobar.

## 9. Aprobar desde una sesión administrativa independiente
```
secure-exec-admin db-operations list --state pending
secure-exec-admin db-operations show OPID
secure-exec-admin db-operations approve OPID     # terminal interactiva; EJECUTA el cambio
secure-exec-admin db-operations reject  OPID
```
Si el resultado es `indeterminate`, no reintente: concilie con `db-operations reconcile` tras verificar en la base.

## 10. Recuperar o desinstalar
```
./install.sh --rollback --list        # respaldos disponibles
./install.sh --rollback [--backup ID]
secure-executor-ctl uninstall         # retira binarios y unidades; CONSERVA credenciales y estado
```
La purga de secretos es un paso aparte y explícito (`uninstall --purge-secrets --confirm-purge DELETE-SECRETS`). Detalle en `ROLLBACK.md`; actualización en `UPDATE.md`.

## Ensayo sin tocar el sistema
`./install.sh --dry-run --root /tmp/raiz-de-prueba` (la raíz debe contener `etc/os-release`) opera sobre ese directorio y nunca usa el `systemctl` real.
