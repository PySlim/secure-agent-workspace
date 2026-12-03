# Validación en Arch Linux (segunda máquina) — procedimiento mínimo

Objetivo: instalar Secure Executor **desde cero** clonando el repositorio privado `PySlim/secure-executor`, y verificar instalación, systemd, permisos, aislamiento de `claude-worker`, CLI, credenciales de laboratorio, aprobación administrativa y persistencia tras reinicio. Reutiliza `install/dist.sh`, `install.sh` (`--dry-run/--install/--verify/--rollback`) y `test/dist001/lab-systemd.sh`; no hay otro mecanismo de instalación.

**Reglas:** VM Arch Linux x86_64 **desechable** (haga una instantánea antes), con systemd como PID 1. Sin credenciales reales (ni cuentas de Brevo ni bases de datos reales): el laboratorio usa PostgreSQL local propio y una clave Brevo ficticia generada al vuelo. Nada de esto toca la máquina de desarrollo.

## Valores esperados (se contrastan con el chat del Product Owner, no con este archivo)
| Dato | Valor |
|---|---|
| Commit a validar (`main`) | `e3ff083030c865d44deb3b80d99131eff760a27c` |
| Tarball construido desde ese commit | `81be0316136b1e2a1504cfacf9a2d4463c0bea3eeacbfdb058d397642cfab85f` |
| `secure-executor-ctl` | `ecaa934c3b3f7cc4324c982d65303874767dcdf8239de8762d3e51fd039a7ab0` |
| `secure-executor` | `c07ca4efadac4ca4d8f9a06c07a8b94fb197cda4c32a96ad94d7910be56de69c` |
| `secure-exec` | `f108e006d57e751ca40817cc74ff8a4cd58a2c42c61c6f8498173506fe2edb37` |
| `secure-exec-admin` | `2a951fa1d3e0b7001f88d576764d930cbf555b53e23ccceb4a57bc7a45b247cc` |
| `lab-systemd.sh` corregido (se entrega aparte) | `cc6897ba9e53d97ee48ef60473e0bb7437f418a579d97ff2767c7ac733f0d379` |

**Importante:** el `lab-systemd.sh` que trae `main` (e3ff083) tiene errores (rutas bajo `/root` ilegibles para el agente, frases de confirmación incorrectas, falta la migración a política v2). Use el archivo corregido que se le entrega por separado; `main` aún no lo contiene (no se ha hecho push).

## Comandos privilegiados (revíselos antes de ejecutar)
Todo lo que se ejecuta como root, y por qué:
| Paso | Comando | Efecto |
|---|---|---|
| 1 | `pacman -Syu --needed …` | instala paquetes y actualiza el sistema |
| 5 | `initdb`, `systemctl enable --now postgresql` | crea e inicia un PostgreSQL local (solo 127.0.0.1) |
| 6 | `install.sh --dry-run` | no cambia nada; muestra el plan |
| 7 | `lab-systemd.sh` fase 1 → `install.sh --install` → `secure-executor-ctl …` | crea usuarios/grupos `brevo-svc`, `claude-worker`, `secure-exec`, `secure-exec-admin`; escribe en `/usr/local/{libexec,bin,sbin}`, `/etc/secure-executor`, `/etc/systemd/system/secure-executor.service(.d)`, `/var/backups/secure-executor`, `/var/lib/secure-executor`; crea la BD `labdb` y los roles `lab_reader`/`lab_writer`; crea `/root/lab`, `/root/secex`, `/home/claude-worker/lab`; inicia el servicio |
| 8 | `lab-systemd.sh --after-reboot` | verifica, y al final **desinstala** (conserva credenciales de laboratorio) |
El instalador no escribe en `/home` de otros usuarios, no concede sudo a nadie y no agrega a nadie a `docker`/`wheel`.

## 1. Paquetes (root)
```
pacman -Syu --needed git go sudo postgresql openssl util-linux file openssh
# opcional para clonar con token en vez de clave SSH:  pacman -S --needed github-cli
```
Si el sistema actualizó el kernel o systemd, reinicie antes de continuar.

## 2. Clonar el repositorio privado (usuario normal, no root)
Elija una opción (el repositorio es privado):
- **A. GitHub CLI:** `gh auth login` (HTTPS, token del navegador) y `gh repo clone PySlim/secure-executor ~/secure-executor`.
- **B. Clave de despliegue de solo lectura:** `ssh-keygen -t ed25519 -f ~/.ssh/secex_deploy -N ""`, el Product Owner añade `~/.ssh/secex_deploy.pub` como *Deploy key* (sin escritura) en el repositorio, y `GIT_SSH_COMMAND='ssh -i ~/.ssh/secex_deploy -o IdentitiesOnly=yes' git clone git@github.com:PySlim/secure-executor.git ~/secure-executor`.
Luego fije el commit y compruebe que está limpio:
```
cd ~/secure-executor
git checkout --detach e3ff083030c865d44deb3b80d99131eff760a27c
git log -1 --format=%H && git status --short | wc -l        # el hash esperado y 0
```

## 3. Construir el paquete (usuario normal)
```
go version                  # si el Go de pacman es anterior a 1.27.4, descarga ese toolchain (necesita red); debe terminar mostrando go1.27.4
install/dist.sh 0.3.0-rc3 ~/secex-out
sha256sum ~/secex-out/*.tar.gz            # = 81be0316…ab85f
(cd ~/secex-out && sha256sum -c *.tar.gz.sha256)
```
`dist.sh` falla si el hash de algún ejecutable no coincide con su propio manifiesto; compare además `secure-executor-ctl` con la tabla de arriba:
`tar -xzOf ~/secex-out/*.tar.gz --wildcards '*/MANIFEST.txt' | grep -E 'linux-amd64|Compilado|Commit'`

## 4. Comprobaciones sin privilegios (opcionales pero recomendadas)
```
tools/secret-scan.sh                       # SECRET_SCAN_OK
go vet ./... && go test -mod=vendor -count=1 ./...
test/dist001/run-local.sh ~/secex-out/*.tar.gz     # 38 pasan, 0 fallan (raíz de ensayo; no toca el sistema)
```

## 5. PostgreSQL de laboratorio (root)
```
sudo -iu postgres initdb --locale=C.UTF-8 --encoding=UTF8 -D /var/lib/postgres/data --auth-local=peer --auth-host=scram-sha-256
systemctl enable --now postgresql
sudo -u postgres psql -qtAc 'select 1'                     # 1
ss -ltn | grep 5432                                        # solo 127.0.0.1 (y ::1)
```
Con `--auth-host=scram-sha-256` las contraseñas de `lab_reader`/`lab_writer` se validan de verdad.

## 6. Revisar antes de instalar (root)
Copie a la VM el `lab-systemd.sh` corregido (por scp o pegándolo) y compruebe su SHA-256 contra la tabla. Después:
```
install -d -m 700 /root/secex-review && tar -xzf /home/<usuario>/secex-out/secure-executor-0.3.0-rc3-linux-amd64.tar.gz -C /root/secex-review
cd /root/secex-review/secure-executor-0.3.0-rc3-linux-amd64
less install.sh                                  # y, si desea, less /ruta/a/lab-systemd.sh
./install.sh --dry-run --expect-sha256 ecaa934c3b3f7cc4324c982d65303874767dcdf8239de8762d3e51fd039a7ab0 --approver root | less
```
Debe terminar con `INSTALL_DRYRUN_OK` y mostrar la plataforma como Arch/Manjaro. No continúe si algo no cuadra. (`/root/secex-review` es solo para revisar; el laboratorio extrae su propia copia en `/root/secex`.)

## 7. Fase 1 del laboratorio (root, tras su revisión)
```
bash /ruta/a/lab-systemd.sh /home/<usuario>/secex-out/secure-executor-0.3.0-rc3-linux-amd64.tar.gz ecaa934c3b3f7cc4324c982d65303874767dcdf8239de8762d3e51fd039a7ab0
```
Resultado esperado: `RESULTADO (fase 1): 33 pasan, 0 fallan`. El registro queda en `/root/dist001-lab.log` (no contiene contraseñas).

## 8. Reinicio y fase 2 (root)
```
systemctl reboot
# tras iniciar sesión como root
bash /ruta/a/lab-systemd.sh --after-reboot
```
Esperado: `RESULTADO (fase 2): 9 pasan, 0 fallan` (servicio activo y habilitado, CLI del agente, `--verify`, lectura, rollback, uninstall).

## 9. Qué se prueba (mapa criterio → prueba)
| Criterio | Pruebas |
|---|---|
| Instalación desde cero, dry-run, reinstalación rechazada | L00–L03, L11 |
| Identidad `claude-worker` sin sudo/wheel/docker, sin leer la configuración | L04–L08 |
| `install.sh --verify` (permisos, aislamiento, unidad, doctor) | L09, R04 |
| Conectores deshabilitados al crearse; habilitación explícita | L10, L21b, L24 |
| Credenciales de laboratorio con permisos 0600 root | L22, L22b |
| Lectura PostgreSQL permitida/denegada según política; escritura por canal de lectura rechazada | L30–L33b |
| Preparación de escrituras sin modificar datos | L34–L36 |
| El agente no puede aprobar; aprobación por identidad administrativa independiente | L37–L39 |
| Persistencia tras reinicio, rollback, uninstall | R01–R09 |

## 10. Evidencia a devolver (sin secretos)
```
{ cat /etc/os-release; uname -r; systemctl --version | head -1; pacman -Q go postgresql sudo | tr '\n' ' '; echo
  git -C /home/<usuario>/secure-executor rev-parse HEAD; sha256sum /home/<usuario>/secex-out/*.tar.gz
  sha256sum /usr/local/libexec/secure-executor /usr/local/bin/secure-exec /usr/local/bin/secure-exec-admin /usr/local/sbin/secure-executor-ctl 2>&1
  id claude-worker; getent group wheel docker; ls -ln /etc/secure-executor /etc/secure-executor/credentials
  systemctl status secure-executor --no-pager 2>&1 | head -15; cat /root/dist001-lab.log; } > /root/arch-evidence.txt 2>&1
```
Revise que `arch-evidence.txt` no contenga nada sensible y envíelo al Product Owner (tras la desinstalación de la fase 2 `/usr/local/libexec/secure-executor` ya no existe: es lo esperado).

## 11. Si algo falla
No “arregle” con sudo ni añadiendo `claude-worker` a grupos: eso invalida la prueba. Conserve `/root/dist001-lab.log` y la salida del paso que falló. `install.sh --rollback --list` muestra los respaldos; `secure-executor-ctl doctor` diagnostica.

## 12. Limpieza
Lo más simple es **destruir la VM**. Manual: `secure-executor-ctl uninstall --purge-secrets --confirm-purge DELETE-SECRETS`, `userdel -r claude-worker`, `userdel brevo-svc`, `groupdel secure-exec secure-exec-admin`, `rm -rf /root/lab /root/secex /root/secex-review`, `sudo -u postgres dropdb labdb` y `dropuser lab_reader lab_writer`.

## Equipo de desarrollo (no debe cambiar)
En la máquina de origen, antes y después (solo lectura): `sha256sum /usr/local/libexec/secure-executor /usr/local/bin/secure-exec /usr/local/bin/secure-exec-admin /usr/local/sbin/secure-executor-ctl; systemctl show secure-executor -p MainPID -p NRestarts`. Línea base: `e8e8baec…39dcb`, `bbf65989…59`, `1d04b655…ca`, `3d5d138f…f5`.
