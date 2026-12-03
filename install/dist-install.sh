#!/usr/bin/env bash
# Secure Executor — instalador de la distribución (se entrega como install.sh en la raíz del paquete).
# Envoltorio delgado sobre secure-executor-ctl: verifica el paquete y delega la instalación (identidades, unidad, permisos, respaldos).
#
#   install.sh --help
#   install.sh --dry-run  [--expect-sha256 HEX] [--approver USER]…     comprueba todo y muestra el plan; NO cambia nada
#   install.sh --install  [--expect-sha256 HEX] [--approver USER]…     instalación nueva (INACTIVA: sin cuentas ni conectores)
#   install.sh --verify   [--expect-sha256 HEX]                        paquete + instalación (solo lectura)
#   install.sh --rollback [--list | --backup ID]                       restaura un respaldo (delegado en secure-executor-ctl)
#
# Opciones: --expect-sha256 HEX  SHA-256 del ejecutable secure-executor-ctl tomado de una REFERENCIA INDEPENDIENTE (no del paquete).
#           --approver USER       operador humano aprobador (repetible); no puede ser la identidad del agente.
#           --root DIR            ensayo aislado: opera sobre DIR en vez de / (no usa el systemctl real).
# Se ejecuta como root (salvo --dry-run y --root). NUNCA a través del agente. No reinicia ni sustituye servicios existentes.
set -euo pipefail
umask 077
export LC_ALL=C
[ -n "${DIST_TEST_ROOT:-}" ] || export PATH=/usr/sbin:/usr/bin:/sbin:/bin

MODE=""; EXPECT=""; ROOT=""; APPROVERS=(); RB_ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) sed -n '2,16p' "$0"; exit 0;;
    --dry-run|--install|--verify|--rollback) [ -z "$MODE" ] || { echo "indique un solo modo"; exit 2; }; MODE="${1#--}";;
    --expect-sha256) EXPECT="${2:?falta el valor}"; shift;;
    --approver) APPROVERS+=("${2:?falta el usuario}"); shift;;
    --root) ROOT="${2:?falta el directorio}"; shift;;
    --list) RB_ARGS+=(--list);;
    --backup) RB_ARGS+=(--backup "${2:?falta el id}"); shift;;
    *) echo "opción desconocida: $1 (use --help)"; exit 2;;
  esac; shift
done
[ -n "$MODE" ] || { sed -n '2,16p' "$0"; exit 2; }
case "$ROOT" in ""|/*) ;; *) echo "--root debe ser una ruta absoluta"; exit 2;; esac
[ -z "$EXPECT" ] || [[ "$EXPECT" =~ ^[0-9a-f]{64}$ ]] || { echo "--expect-sha256 debe ser un SHA-256 en hexadecimal minúsculo (64 caracteres)"; exit 2; }

PKG="$(cd "$(dirname "$0")" && pwd -P)"; BIN="$PKG/linux-amd64"; CTL="$BIN/secure-executor-ctl"
FAILS=0; WARNS=0
say(){ printf '%s\n' "$*"; }
ok(){ printf '  [ok]    %s\n' "$*"; }
bad(){ printf '  [FALLO] %s\n' "$*"; FAILS=$((FAILS+1)); }
warn(){ printf '  [AVISO] %s\n' "$*"; WARNS=$((WARNS+1)); }
die(){ printf 'ERROR: %s\n' "$*" >&2; exit "${2:-1}"; }
CTLOPTS=(); [ -z "$ROOT" ] || CTLOPTS=(--root "$ROOT")
R="$ROOT"

# propietario:modo; en un ensayo (--root, sin root) el propietario no se puede comprobar y se normaliza a 0
own_mode(){ if [ -n "$ROOT" ]; then printf '0:%s' "$(stat -c %a "$1")"; else stat -c '%u:%a' "$1"; fi; }

# ---------- 1. integridad y procedencia del paquete ----------
check_package() {
  say "== Paquete ($PKG)"
  [ -f "$PKG/SHA256SUMS" ] && [ -f "$PKG/VERSION" ] && [ -f "$PKG/MANIFEST.txt" ] || { bad "faltan SHA256SUMS, VERSION o MANIFEST.txt: no es un paquete de distribución"; return 1; }
  if [ -n "$(find "$PKG" -type l)" ]; then bad "el paquete contiene enlaces simbólicos"; return 1; fi
  if (cd "$PKG" && sha256sum -c --quiet SHA256SUMS >/dev/null 2>&1); then ok "SHA256SUMS: todos los archivos coinciden"; else bad "SHA256SUMS: algún archivo fue modificado o falta"; return 1; fi
  if diff <(cd "$PKG" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | sort) <(awk '{print $2}' "$PKG/SHA256SUMS" | sort) >/dev/null; then ok "el manifiesto es exactamente la lista de archivos (ninguno añadido)"; else bad "hay archivos que el manifiesto no declara (o al revés)"; return 1; fi
  VER="$(cat "$PKG/VERSION")"
  [[ "$VER" =~ ^0\.3\.0-(rc|beta|alpha)[0-9]+$ ]] || { bad "versión no reconocida: $VER"; return 1; }
  ok "versión $VER (prerelease)"
  local actual; actual="$(sha256sum < "$CTL" | cut -d' ' -f1)"
  if [ -n "$EXPECT" ]; then
    [ "$actual" = "$EXPECT" ] && ok "secure-executor-ctl coincide con la referencia independiente" || { bad "secure-executor-ctl ($actual) NO coincide con --expect-sha256: no continúe"; return 1; }
  else warn "sin --expect-sha256: el paquete solo se autoverifica (un paquete manipulado entero también se autoverificaría). Contraste $actual con la referencia publicada por otro canal"; fi
  [ "$("$CTL" version)" = "$VER" ] && ok "secure-executor-ctl informa $VER" || { bad "la versión de secure-executor-ctl no es $VER"; return 1; }
  [ "$("$BIN/secure-exec" version)" = "secure-exec $VER" ] && ok "secure-exec informa $VER" || { bad "la versión de secure-exec no es $VER"; return 1; }
  for b in secure-executor secure-exec secure-exec-admin secure-executor-ctl; do
    grep -q "  linux-amd64/$b\$" "$PKG/MANIFEST.txt" && grep -q "^$(sha256sum < "$BIN/$b" | cut -d' ' -f1)  linux-amd64/$b\$" <(sed 's/^ *//' "$PKG/MANIFEST.txt") || { bad "MANIFEST.txt no coincide con $b"; return 1; }
  done; ok "MANIFEST.txt coincide con los 4 ejecutables"
}

# ---------- 2. plataforma, privilegios y destino ----------
check_host() {
  say "== Sistema"
  [ "$(uname -m)" = x86_64 ] && ok "arquitectura x86_64" || { bad "arquitectura $(uname -m): esta distribución es solo linux/amd64"; return 1; }
  [ "$(uname -s)" = Linux ] || { bad "solo Linux"; return 1; }
  local plat; plat="$("$CTL" "${CTLOPTS[@]}" platform 2>&1)" || true
  if [ -n "$ROOT" ] && [ ! -f "$ROOT/etc/os-release" ]; then warn "la raíz de ensayo no tiene etc/os-release: plataforma no evaluada"
  elif printf '%s' "$plat" | grep -q 'supported: true'; then ok "plataforma: $(printf '%s' "$plat" | head -1)"; else bad "plataforma no soportada: $plat"; return 1; fi
  if [ -z "$ROOT" ]; then
    command -v systemctl >/dev/null 2>&1 && ok "systemd presente" || { bad "systemctl no encontrado"; return 1; }
    for t in groupadd useradd usermod; do command -v "$t" >/dev/null 2>&1 || { bad "falta $t"; return 1; }; done
    if [ "$(id -u)" -ne 0 ]; then
      if [ "$MODE" = dry-run ]; then warn "no es root: el dry-run no puede leer /etc/secure-executor; ejecútelo como root para igualar la instalación"; else bad "se requiere root"; return 1; fi
    else ok "ejecutando como root"; fi
  fi
  # rutas destino: NINGÚN componente (ni los directorios padre) puede ser un enlace simbólico (resistencia a redirecciones)
  local p c comp acc
  for p in /usr/local/bin/secure-exec /usr/local/sbin/secure-executor-ctl /usr/local/libexec/secure-executor /etc/systemd/system/secure-executor.service /etc/secure-executor /var/backups/secure-executor; do
    acc=""; IFS=/ read -ra comp <<< "${p#/}"
    for c in "${comp[@]}"; do acc="$acc/$c"; if [ -L "$R$acc" ]; then bad "$acc es un enlace simbólico: no se instala sobre rutas redirigidas"; return 1; fi; done
  done; ok "rutas destino (y sus directorios padre) sin enlaces simbólicos"
}

previous_install() {
  local p; for p in /usr/local/libexec/secure-executor /usr/local/bin/secure-exec /usr/local/bin/secure-exec-admin /usr/local/sbin/secure-executor-ctl /etc/systemd/system/secure-executor.service /etc/secure-executor/accounts.json; do
    [ -e "$R$p" ] || [ -L "$R$p" ] && { echo "$p"; return 0; }
  done; return 1
}

pending_banner() {
  cat <<'EOT'

CONFIGURACIÓN INICIAL PENDIENTE — el servicio queda INACTIVO a propósito:
  · No hay cuentas, credenciales ni conectores. Esta instalación NO incluye ni inventa ningún secreto.
  · Siguiente paso (terminal administrativa de root, nunca el agente):  secure-executor-ctl account add --alias <alias> --key-file <archivo> --apply
  · Luego: conectores (connection propose/apply), permisos del agente (change propose/apply grant) y  install.sh --verify.
  Guía completa: docs/INSTALL-GUIDE.md
EOT
}

case "$MODE" in
  dry-run|install)
    check_package || die "el paquete no supera la verificación; no se continúa" 3
    check_host || die "el sistema no cumple los requisitos; no se continúa" 3
    if prev="$(previous_install)"; then
      bad "ya existe una instalación ($prev). Este instalador solo hace instalaciones NUEVAS y no sobrescribe nada"
      die "para actualizar use  secure-executor-ctl upgrade --src $BIN  tras leer docs/UPDATE.md; para recuperar,  install.sh --rollback" 4
    fi
    ok "no hay instalación previa"
    ARGS=(); for a in "${APPROVERS[@]+"${APPROVERS[@]}"}"; do ARGS+=(--approver "$a"); done
    if [ "$MODE" = dry-run ]; then
      say "== Plan (simulacro; no se cambia nada)"
      "$CTL" "${CTLOPTS[@]}" --dry-run install --src "$BIN" "${ARGS[@]+"${ARGS[@]}"}"
      say; say "INSTALL_DRYRUN_OK"; exit 0
    fi
    say "== Instalación"
    "$CTL" "${CTLOPTS[@]}" install --src "$BIN" "${ARGS[@]+"${ARGS[@]}"}"
    pending_banner; say; say "INSTALL_OK (configuración inicial pendiente)";;
  verify)
    FAILS=0
    if [ -f "$PKG/SHA256SUMS" ]; then check_package || true; else warn "ejecutado fuera de un paquete: se omite la verificación del paquete"; fi
    say "== Instalación"
    for b in secure-executor:/usr/local/libexec secure-exec:/usr/local/bin secure-exec-admin:/usr/local/bin secure-executor-ctl:/usr/local/sbin; do
      n="${b%%:*}"; d="${b#*:}"; f="$R$d/$n"
      [ -f "$f" ] && [ ! -L "$f" ] || { bad "$d/$n no existe o es un enlace"; continue; }
      [ "$(own_mode "$f")" = "0:755" ] || bad "$d/$n debe ser root:root 0755 (es $(stat -c '%U:%a' "$f"))"
      if [ -f "$BIN/$n" ]; then [ "$(sha256sum < "$f" | cut -d' ' -f1)" = "$(sha256sum < "$BIN/$n" | cut -d' ' -f1)" ] && ok "$d/$n es el ejecutable del paquete" || bad "$d/$n DIFIERE del paquete"; fi
    done
    for d in /etc/secure-executor /etc/secure-executor/credentials; do
      [ -d "$R$d" ] || { bad "falta $d"; continue; }
      [ "$(own_mode "$R$d")" = "0:700" ] && ok "$d root 0700" || bad "$d debe ser root:root 0700 (es $(stat -c '%U:%a' "$R$d"))"
    done
    if [ -d "$R/etc/secure-executor/credentials" ]; then
      while IFS= read -r -d '' f; do [ "$(own_mode "$f")" = "0:600" ] || bad "credencial ${f#"$R"} debe ser root:root 0600"; done < <(find "$R/etc/secure-executor/credentials" -type f -print0)
      [ -z "$(find "$R/etc/secure-executor/credentials" -type l)" ] || bad "hay enlaces simbólicos dentro de credentials/"
    fi
    for f in accounts.json policy.json connections.json; do [ ! -e "$R/etc/secure-executor/$f" ] || { [ "$(own_mode "$R/etc/secure-executor/$f")" = "0:600" ] || [ "$(own_mode "$R/etc/secure-executor/$f")" = "0:640" ] || bad "$f con permisos inesperados"; }; done
    # aislamiento del agente (R1): la identidad del agente no puede tener grupos privilegiados ni sudo
    W=claude-worker
    if [ -z "$ROOT" ]; then
      if id "$W" >/dev/null 2>&1; then
        g="$(id -nG "$W")"; for p in wheel sudo admin root docker podman lxd libvirt kvm disk adm shadow; do case " $g " in *" $p "*) bad "$W pertenece al grupo privilegiado $p";; esac; done
        [ "$FAILS" -ne 0 ] || ok "$W sin grupos privilegiados ($g)"
        if command -v sudo >/dev/null 2>&1; then if sudo -n -l -U "$W" 2>&1 | grep -qiE 'not allowed|no está autorizado|may not run'; then ok "$W sin permisos sudo"; else bad "$W tiene permisos sudo"; fi; fi
        [ "$(id -u "$W")" -ne 0 ] && ok "$W no es uid 0" || bad "$W es uid 0"
      else warn "la identidad $W no existe (¿instalación personalizada con --worker-user?)"; fi
      systemd-analyze verify /etc/systemd/system/secure-executor.service >/dev/null 2>&1 && ok "unidad systemd válida (systemd-analyze verify)" || warn "systemd-analyze verify no pudo validar la unidad (¿configuración pendiente?)"
      st="$(systemctl is-active secure-executor 2>&1 || true)"; say "  [info]  servicio secure-executor: $st (inactivo es lo esperado hasta añadir la primera cuenta)"
    fi
    say "== Diagnóstico de secure-executor-ctl (doctor)"
    if [ -x "$R/usr/local/sbin/secure-executor-ctl" ]; then
      out="$("$R/usr/local/sbin/secure-executor-ctl" "${CTLOPTS[@]}" doctor 2>&1)" && ok "doctor sin fallos" || {
        if [ ! -e "$R/etc/secure-executor/accounts.json" ]; then warn "doctor informa fallos, esperables mientras la configuración inicial siga PENDIENTE (sin accounts.json):"; printf '%s\n' "$out" | grep -E 'FAIL|WARN' | sed 's/^/        /'
        else bad "doctor informa fallos:"; printf '%s\n' "$out" | grep -E 'FAIL' | sed 's/^/        /'; fi; }
    else bad "secure-executor-ctl no está instalado"; fi
    say; if [ "$FAILS" -eq 0 ]; then say "VERIFY_OK ($WARNS aviso/s)"; else say "VERIFY_FALLO ($FAILS fallo/s)"; exit 1; fi;;
  rollback)
    [ -n "$ROOT" ] || [ "$(id -u)" -eq 0 ] || die "se requiere root" 3
    [ -x "$R/usr/local/sbin/secure-executor-ctl" ] || die "no hay secure-executor-ctl instalado: nada que restaurar" 4
    "$R/usr/local/sbin/secure-executor-ctl" "${CTLOPTS[@]}" rollback "${RB_ARGS[@]+"${RB_ARGS[@]}"}";;
esac
