#!/usr/bin/env bash
# Escaneo de secretos y datos privados del repositorio (árbol versionado + TODO el historial de todas las refs). Sin dependencias externas.
# Imprime SOLO categoría, ruta y conteo: nunca el valor encontrado. Sale con 1 si hay hallazgos.
#   tools/secret-scan.sh [--tree-only]
# Los falsos positivos conocidos (fixtures ficticios) están en ALLOW con su motivo; todo lo demás es un hallazgo.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
declare -A P=(
 [clave-privada-PEM]='-----BEGIN [A-Z ]*PRIVATE KE[Y]-----'
 [clave-api-brevo]='xkeysi[b]-[A-Za-z0-9]{20,}|xsmtpsi[b]-[A-Za-z0-9]{20,}'
 [clave-aws]='AKI[A][0-9A-Z]{16}'
 [token-github-slack]='gh[pousr]_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}'
 [url-con-credencial]='[a-z]+://[^/[:space:]:@<>$]+:[^/[:space:]@<>$]{3,}@[A-Za-z0-9.-]+'
 [ruta-personal]='/home/sli[m]|/Documento[s]/'
 [correo-personal]='[A-Za-z0-9._%+-]+@(gmail|hotmail|outlook|yahoo)\.[a-z]+'
 [asignacion-secreto]='(password|passwd|secret|token|api[_-]?key)[[:space:]]*[:=][[:space:]]*["'"'"'][^"'"'"'$ {}<>]{12,}["'"'"']'
)
# ruta|categoría|motivo
ALLOW=(
 'cmd/secexctl/conn_test.go|clave-privada-PEM|fixture ficticio: el contenido decodifica a un texto de prueba, no es una clave'
 'internal/connections/connections_test.go|url-con-credencial|caso negativo de validación con una credencial inventada'
 'internal/ws/manifest_test.go|url-con-credencial|caso negativo: el manifiesto debe rechazar una URL con contraseña (inventada)'
 'internal/ws/manifest_init_test.go|url-con-credencial|remotos git con un token inventado: la plantilla debe descartarlo'
 'cmd/ws/manifest_init_test.go|url-con-credencial|remoto git con un token inventado: no debe llegar al manifiesto'
 'internal/ws/aws_test.go|clave-aws|id de clave inventado (AKIAFAKEKEYID…): prueba del alta de conexiones AWS'
 'internal/ws/ux_test.go|clave-aws|ids de clave inventados: prueba de la validación del formato del id'
 'internal/server/aws_test.go|clave-privada-PEM|texto falso (BEGIN … PRIVATE KEY-----FAKEFAKE): la salida con secretos debe retenerse'
 'internal/server/legacy_test.go|asignacion-secreto|constante de prueba con marca de ficticio (gitleaks la permite por regla y ruta)'
)
allowed(){ local a; for a in "${ALLOW[@]}"; do [ "$(echo "$a" | cut -d'|' -f1,2)" = "$1|$2" ] && return 0; done; return 1; }
scan(){ # $1 = revisión, o vacío para el árbol de trabajo; imprime un HALLAZGO por línea
  local rev="$1" c f files
  for c in "${!P[@]}"; do
    if [ -z "$rev" ]; then files=$(git grep -IlE -e "${P[$c]}" -- . ':!vendor' 2>/dev/null || true)
    else files=$(git grep -IlE -e "${P[$c]}" "$rev" -- . ':!vendor' 2>/dev/null | sed 's/^[0-9a-f]*://' || true); fi
    for f in $files; do allowed "$f" "$c" || echo "HALLAZGO [$c] ${rev:-árbol}: $f"; done
  done
}
OUT=$(mktemp); trap 'rm -f "$OUT"' EXIT
echo "== árbol versionado (sin vendor/)"; scan "" >> "$OUT"
if [ "${1:-}" != "--tree-only" ]; then
  echo "== historial ($(git rev-list --all | wc -l) commits)"
  for r in $(git rev-list --all); do scan "$r"; done >> "$OUT"
fi
echo "== nombres de archivo sensibles y archivos grandes"
# Excepción verificada: los paquetes públicos de CA de Amazon RDS (workspace/images/executor/ca/rds/*.pem) solo pueden
# contener certificados; cualquier otra cosa en ellos (una clave, texto) es un hallazgo.
RDS_CA='^workspace/images/executor/ca/rds/[a-z0-9-]+\.pem$'
git ls-files | grep -E '(^|/)(\.env(\..*)?|[^/]*\.pem|[^/]*\.key|[^/]*\.p12|[^/]*\.bak|approver\.json)$|(^|/)(accounts\.d|credentials|backup[^/]*)/' | grep -v '^vendor/' | grep -Ev "$RDS_CA" | sed 's/^/HALLAZGO [archivo-sensible] /' >> "$OUT" || true
for f in $(git ls-files | grep -E "$RDS_CA"); do
  if grep -v -e '^-----\(BEGIN\|END\) CERTIFICATE-----$' -e '^[A-Za-z0-9+/=]*$' "$f" | grep -q .; then echo "HALLAZGO [ca-no-solo-certificados] $f"; fi
done >> "$OUT"
git ls-files -z | xargs -0 -r du -k 2>/dev/null | awk '$1>12288{print "HALLAZGO [archivo-grande] "$2}' >> "$OUT"
sort -u "$OUT" -o "$OUT"
if [ -s "$OUT" ]; then cat "$OUT"; echo "SECRET_SCAN_FALLO ($(wc -l < "$OUT") hallazgos)"; exit 1; fi
echo "SECRET_SCAN_OK"
