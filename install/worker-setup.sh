#!/usr/bin/env bash
# Prepara el entorno de la identidad dedicada de Claude Code (claude-worker) DESPUÉS de crear el usuario
# (secure-executor-ctl install/upgrade). Idempotente. NO crea el usuario, NO instala Claude Code, NO copia
# nada del home del operador y NO escribe credenciales: la autenticación es interactiva y propia del worker.
#
# Uso: sudo install/worker-setup.sh --release DIR_DEL_RELEASE [--dry-run] [--deny-home DIR]...
#      (pruebas: --home DIR --no-chown [--passwd ARCHIVO] permite ensayar sin root en un directorio temporal)
#
# Denegaciones de lectura de los homes ajenos (defensa en profundidad, NO un control de seguridad): se DERIVAN del sistema (cuentas con
# shell de login, UID ≥ 1000, distintas del worker) y de los --deny-home explícitos. Cada ruta se valida de forma estricta (absoluta,
# solo [A-Za-z0-9._-] y «/», sin «.» ni «..» ni comodines ni comillas) antes de escribirla en el JSON; si alguna NO puede expresarse con
# seguridad el script FALLA (cierra en vez de omitir una restricción). No modifica cuentas ni grupos.
set -eu
set -f   # sin expansión de comodines: ningún valor se reinterpreta como un patrón de archivos
REL=""; DRY=0; WHOME=""; NOCHOWN=0; WU=claude-worker; PASSWD_SRC=""; EXTRA_DENY=""
while [ $# -gt 0 ]; do case "$1" in
  --release) REL="${2:?}"; shift;; --dry-run) DRY=1;; --home) WHOME="${2:?}"; shift;; --no-chown) NOCHOWN=1;; --user) WU="${2:?}"; shift;;
  --passwd) PASSWD_SRC="${2:?}"; shift;; --deny-home) case "${2:?}" in *$'\n'*) echo "FALLO: --deny-home no admite saltos de línea"; exit 2;; esac; EXTRA_DENY="$EXTRA_DENY
$2"; shift;;
  *) echo "opción desconocida: $1"; exit 2;; esac; shift; done
printf '%s' "$WU" | grep -Eq '^[a-z_][a-z0-9_-]{0,31}$' || { echo "FALLO: nombre de usuario no válido: $WU"; exit 2; }
[ -z "$PASSWD_SRC" ] || [ "$NOCHOWN" = 1 ] || { echo "--passwd solo se admite con --no-chown (ensayo)"; exit 2; }
[ -n "$REL" ] && [ -f "$REL/skill/brevo/SKILL.md" ] || { echo "falta --release DIR (con skill/brevo/SKILL.md)"; exit 2; }
if [ -z "$WHOME" ]; then
  [ "$DRY" = 1 ] || [ "$(id -u)" = 0 ] || { echo "ejecutar como root (sudo) o usar --dry-run"; exit 2; }
  id "$WU" >/dev/null 2>&1 || { echo "FALLO: no existe el usuario $WU (créelo antes con secure-executor-ctl install/upgrade)"; exit 1; }
  WHOME="$(getent passwd "$WU" | cut -d: -f6)"
  case "$WHOME" in /home/"$WU") ;; *) echo "FALLO: el home de $WU es $WHOME (se esperaba /home/$WU)"; exit 1;; esac
  for g in $(id -nG "$WU"); do case "$g" in wheel|sudo|admin|docker|podman|lxd|libvirt|disk|adm|root|secure-exec-admin) echo "FALLO: $WU pertenece al grupo privilegiado $g"; exit 1;; esac; done
else
  [ "$NOCHOWN" = 1 ] || { echo "--home solo se admite con --no-chown (ensayo)"; exit 2; }
fi
run() { if [ "$DRY" = 1 ]; then echo "DRY: $*"; else "$@"; fi; }
own() { [ "$NOCHOWN" = 1 ] || run chown -R "$WU:$WU" "$@"; }
echo "• home de $WU: $WHOME"
run install -d -m 0700 "$WHOME"; [ "$NOCHOWN" = 1 ] || run chown "$WU:$WU" "$WHOME"
run chmod 0700 "$WHOME"
run install -d -m 0700 "$WHOME/projects" "$WHOME/.claude" "$WHOME/.claude/skills"
# Skill v0.2: solo en el worker; si ya hay una distinta se conserva como .prev
SK="$WHOME/.claude/skills/brevo"
if [ -d "$SK" ] && ! diff -rq "$REL/skill/brevo" "$SK" >/dev/null 2>&1; then run mv "$SK" "$SK.prev-$(date +%Y%m%dT%H%M%S)"; fi
[ -d "$SK" ] || { run mkdir -p "$SK"; run cp -r "$REL/skill/brevo/." "$SK/"; run chmod -R go-w,u+rwX "$SK"; }
# homes ajenos que se deniegan: derivados del sistema + explícitos, validados (fallo cerrado)
safe_path() { # ruta absoluta de caracteres seguros, sin «.»/«..» ni «/» solo
  case "$1" in /|*/./*|*/../*|*/.|*/..|*//*) return 1;; esac
  printf '%s' "$1" | grep -Eq '^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
}
DENY_HOMES=""
add_deny() { safe_path "$1" || { echo "FALLO: no se puede expresar con seguridad la denegación de lectura de «$1» (ruta no válida): revise la cuenta o use --deny-home con una ruta válida; no se escribe nada"; exit 1; }
  case " $DENY_HOMES " in *" $1 "*) ;; *) DENY_HOMES="$DENY_HOMES $1";; esac; }
if [ -n "$PASSWD_SRC" ]; then ACCTS="$(cat "$PASSWD_SRC")"; else ACCTS="$(getent passwd)"; fi
while IFS=: read -r name _ uid _ _ home shell; do
  [ -n "$name" ] || continue
  case "$uid" in ''|*[!0-9]*) continue;; esac
  [ "$uid" -ge 1000 ] && [ "$uid" -lt 60000 ] || continue
  [ "$name" != "$WU" ] || continue
  case "$shell" in */nologin|*/false) continue;; esac     # cuentas sin login: no son homes personales
  [ "$home" != "$WHOME" ] || continue
  add_deny "$home"
done <<EOF_ACCTS
$ACCTS
EOF_ACCTS
while IFS= read -r d; do [ -n "$d" ] || continue; add_deny "$d"; done <<EOF_DENY
$EXTRA_DENY
EOF_DENY
DENY_JSON='"Read(//etc/**)", "Read(//root/**)"'
for h in $DENY_HOMES; do DENY_JSON="$DENY_JSON, \"Read(/$h/**)\""; done
DENY_JSON="$DENY_JSON, \"Read(//run/credentials/**)\", \"Read(//var/lib/secure-executor/**)\""
# permisos de Claude Code del worker: defensa en profundidad (NO es un control de seguridad)
SET="$WHOME/.claude/settings.json"
if [ ! -e "$SET" ]; then
  if [ "$DRY" = 1 ]; then echo "DRY: escribir $SET (permisos mínimos; homes ajenos denegados:${DENY_HOMES:- ninguno})"; else
    printf '{\n  "permissions": {\n    "allow": ["Bash(secure-exec brevo:*)"],\n    "deny": ["Bash(sudo:*)", "Bash(su:*)", "Bash(secure-exec-admin:*)", "Bash(curl:*)", "Bash(wget:*)",\n             %s]\n  }\n}\n' "$DENY_JSON" > "$SET"
    chmod 0600 "$SET"; echo "• homes ajenos denegados:${DENY_HOMES:- ninguno}"; fi
else echo "• $SET ya existe: se conserva"; fi
own "$WHOME/projects" "$WHOME/.claude"
cat <<TXT

Siguiente (manual, como $WU en su sesión aislada; secure-executor-ctl print-worker-command):
  1. Instalar Claude Code PARA EL WORKER (claude install, o copia root del binario): ver docs/guias/04.
  2. Autenticar de forma interactiva e independiente:  claude auth login   (o una API key dedicada). NUNCA copiar ~/.claude del operador.
  3. Verificar: sudo secure-executor-ctl worker check
TXT
if [ "$DRY" = 0 ] && [ "$NOCHOWN" = 0 ] && command -v secure-executor-ctl >/dev/null; then secure-executor-ctl worker check || true; fi
