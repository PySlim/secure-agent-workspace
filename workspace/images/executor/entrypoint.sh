#!/bin/sh
# Arranque de secure-executor en contenedor. Hace lo que systemd hace en la instalación nativa:
#   LoadCredential= → copia privada en CREDENTIALS_DIRECTORY · ExecStartPre= → check-config
#   RuntimeDirectory=/StateDirectory= → directorios con dueño y modo · User=/Group= → demonio sin capacidades
# La configuración la gestiona secure-executor-ctl --root /srv/secex («secex-ctl», vía «ws»).
set -eu
umask 077
R=/srv/secex
EXE=/usr/local/libexec/secure-executor
CRED=/run/credentials/secure-executor
CFG=$R/etc/secure-executor
DROPIN=$R/etc/systemd/system/secure-executor.service.d/50-secexctl-credentials.conf
log() { echo "executor: $*"; }

# 1. Esqueleto de la raíz de ctl (se renueva desde la imagen en cada arranque).
install -d -m 0755 "$R" "$R/etc" "$R/usr/local/libexec"
install -m 0644 /opt/secex/skel/passwd "$R/etc/passwd"
install -m 0644 /opt/secex/skel/group "$R/etc/group"
install -m 0644 /etc/os-release "$R/etc/os-release"
install -m 0755 "$EXE" "$R/usr/local/libexec/secure-executor"
install -d -m 0700 "$CFG" "$CFG/credentials" "$R/proposals"

# 2. Primera vez: catálogo y política mínimos. El agente es «claude» (uid 1000 en el workspace) y el
#    aprobador, root del contenedor (solo alcanzable con «podman exec» desde el host).
#    El catálogo de Brevo exige al menos una cuenta: se crea una deshabilitada de relleno.
#    Sin cuentas de Brevo: catálogo vacío (válido desde la fase 3; sin archivo, el demonio entraría en modo v0.1).
PLACEHOLDER='{"version": 1, "accounts": [{"id": "acct-0000", "alias": "sin-brevo", "name": "(sin cuentas de Brevo)", "enabled": false, "credential": "brevo_sin_cuenta"}]}'
if [ ! -f "$CFG/accounts.json" ]; then
  log "inicializando configuración"
  printf '%s\n' '{"version": 1, "accounts": []}' > "$CFG/accounts.json"
elif [ "$(cat "$CFG/accounts.json")" = "$PLACEHOLDER" ]; then
  # Migración: la cuenta de relleno de versiones anteriores (solo si el archivo es EXACTAMENTE ese relleno).
  log "migrando: se retira la cuenta de relleno «sin-brevo» (catálogo sin cuentas)"
  printf '%s\n' '{"version": 1, "accounts": []}' > "$CFG/accounts.json"
  [ ! -f "$DROPIN" ] || sed -i '/^LoadCredential=brevo_sin_cuenta:/d' "$DROPIN"
fi
if [ ! -f "$CFG/policy.json" ]; then
  cat > "$CFG/policy.json" <<'J'
{"version": 2,
 "identities": [{"name": "claude", "uid": 1000, "role": "agent"}, {"name": "root", "uid": 0, "role": "approver"}],
 "grants": [], "connection_grants": []}
J
fi

# 3. CREDENTIALS_DIRECTORY, como LoadCredential=nombre:ruta (solo rutas bajo /etc/secure-executor).
rm -rf "$CRED"; install -d -m 0700 "$CRED"
if [ -f "$DROPIN" ]; then LIST=$(sed -n 's/^LoadCredential=//p' "$DROPIN")
else LIST="accounts.json:/etc/secure-executor/accounts.json
policy.json:/etc/secure-executor/policy.json"; fi
while IFS= read -r l; do
  [ -n "$l" ] || continue
  name=${l%%:*}; path=${l#*:}
  case "$name" in ''|*[!A-Za-z0-9._-]*) log "nombre de credencial no válido: $name" >&2; exit 1 ;; esac
  case "$path" in /etc/secure-executor/*) ;; *) log "ruta de credencial fuera de /etc/secure-executor: $path" >&2; exit 1 ;; esac
  case "$path" in *..*) log "ruta de credencial no válida: $path" >&2; exit 1 ;; esac
  if [ -d "$R$path" ] && [ ! -L "$R$path" ]; then cp -R "$R$path" "$CRED/$name"
  elif [ -f "$R$path" ] && [ ! -L "$R$path" ]; then cp "$R$path" "$CRED/$name"
  else log "AVISO: falta la credencial $name ($path): esa cuenta/conexión quedará inutilizable"
  fi
done <<EOF2
$LIST
EOF2
chown -R secex:secure-exec "$CRED"; chmod -R u=rX,go= "$CRED"

# 4. Validación previa (si falla, no arranca).
set -- "$CRED/accounts.json" "$CRED/policy.json"
[ -f "$CRED/connections.json" ] && set -- "$@" "$CRED/connections.json"
"$EXE" check-config "$@"

# 5. Directorios del servicio: estado (0700), socket del agente (volumen compartido con el workspace, 0750
#    grupo secure-exec) y canal de aprobación (solo dentro de este contenedor).
chown secex:secure-exec /var/lib/secure-executor && chmod 0700 /var/lib/secure-executor
chown secex:secure-exec /run/secure-executor && chmod 0750 /run/secure-executor
find /run/secure-executor -mindepth 1 ! -type s -exec rm -rf {} + 2>/dev/null || true
install -d -m 0750 -o secex -g secure-exec-admin /run/secure-executor-admin

# 6. CLI del agente para el workspace (volumen de solo lectura allí): siempre la misma versión que el demonio.
if [ -d /opt/secex-bin ]; then
  chmod 0755 /opt/secex-bin && install -m 0755 /usr/local/bin/secure-exec /opt/secex-bin/secure-exec
  # The agent's CLI names this launcher's approval command in its hints («ws admin …», not «sudo secure-exec-admin …»).
  printf 'admin_command=ws admin\n' > /opt/secex-bin/secure-exec.conf && chmod 0644 /opt/secex-bin/secure-exec.conf
fi

# 7. Demonio: usuario de servicio, sin capacidades, sin nuevos privilegios.
log "arrancando secure-executor"
exec setpriv --reuid=secex --regid=secure-exec --groups=secure-exec-admin \
     --inh-caps=-all --bounding-set=-all --no-new-privs \
     env -i PATH=/usr/bin CREDENTIALS_DIRECTORY="$CRED" "$EXE"
