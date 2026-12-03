# Validación obligatoria en una VM Linux con systemd real (segunda máquina)

Esta validación es el criterio de aceptación de la distribución. Un contenedor (Docker) **no la sustituye**; solo puede ser prueba complementaria y debe rotularse así.

## Requisitos de la VM
Ubuntu 24.04 LTS (o Manjaro/Arch) **limpia y desechable**, con systemd como PID 1, x86_64, acceso root, red solo para `apt`. Sin Docker, sin los usuarios del proyecto y **sin credenciales reales** (ni cuentas de Brevo ni bases de producción). Use `test/dist001/cloud-init/user-data` para crearla (instala PostgreSQL local desechable).

## Entrega a la VM
1. En la máquina de origen NO se instala nada. Copie por un canal independiente a la VM: el tarball, y la referencia (`REFERENCE.txt`) con el SHA-256 del tarball y de `secure-executor-ctl` (que debe llegar por OTRO canal, p. ej. el mensaje del Product Owner).
2. Copie también `test/dist001/lab-systemd.sh` desde el repositorio de distribución.
3. En la VM, como root: `sha256sum <tarball>` y compare con la referencia.

## Ejecución
```
bash lab-systemd.sh /root/secure-executor-0.3.0-rc3-linux-amd64.tar.gz <SHA-256 de secure-executor-ctl>
systemctl reboot
bash lab-systemd.sh --after-reboot
```
Conserve `/root/dist001-lab.log`. Resultado esperado: todas las líneas `PASS`, sin `FAIL`.

## Qué verifica
| Criterio | Pruebas |
|---|---|
| Instalación desde cero, dry-run | L00-L03 |
| Identidad de agente sin sudo/wheel/docker | L04-L08 |
| `install.sh --verify` | L09 |
| Daemon inactivo hasta configurar; persistencia tras reinicio | L10, R01-R03 |
| Reinstalación rechazada sin modificar nada | L11 |
| Conectores inicialmente deshabilitados; habilitación explícita | L21b, L21c |
| Credenciales con permisos seguros (0600 root) | L09 (`--verify`) |
| Consultas PostgreSQL de solo lectura; escritura por canal de lectura rechazada | L30-L33 |
| Preparación de escrituras, que no modifica datos | L34-L36 |
| El agente no puede aprobar; aprobación por identidad administrativa separada | L37-L39 |
| Rollback, uninstall que conserva credenciales | tras reinicio: L40-L42 |

## Ausencia de modificaciones en la máquina de origen
La máquina de origen no participa en la prueba. Para dejarlo demostrado, antes y después ejecute allí (solo lectura): `sha256sum /usr/local/libexec/secure-executor /usr/local/bin/secure-exec /usr/local/bin/secure-exec-admin /usr/local/sbin/secure-executor-ctl; systemctl show secure-executor -p MainPID -p NRestarts` y compare.

## Pendiente de este laboratorio (no ejecutado por el autor)
Todo lo anterior. Resultados: adjúntelos al informe de aceptación; la distribución no puede considerarse aceptada hasta entonces.
