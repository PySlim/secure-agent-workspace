#!/usr/bin/env bash
# DIST-001 — construye la distribución instalable de Secure Executor (linux/amd64): 4 ejecutables, instalador, guías, manifiesto.
#   install/dist.sh [VERSION] [DESTINO]       (por omisión 0.3.0-rc3 y ./dist001-out)
# No instala ni publica nada. Reproducible: -mod=vendor -trimpath -buildvcs=false, tar ordenado, mtime 0, gzip -n.
# Variables: GO=ruta/al/go · DIST_ALLOW_DIRTY=1 (paquete PROVISIONAL con árbol sin commit; el nombre y el manifiesto lo declaran)
set -euo pipefail
cd "$(dirname "$0")/.."
VER="${1:-0.3.0-rc3}"; OUT="${2:-dist001-out}"; GO="${GO:-go}"
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT";; esac
case "$OUT" in */backups*|*/respaldos*|*/backup-*) echo "el destino no puede ser un directorio de respaldos"; exit 2;; esac
# Solo prerelease: la 0.3.0 estable está reservada hasta la aceptación de los controles pendientes.
[[ "$VER" =~ ^0\.3\.0-(rc|beta|alpha)[0-9]+$ ]] || { echo "versión no admitida ($VER): solo prerelease 0.3.0-rcN|betaN|alphaN"; exit 2; }
FULL="$(git rev-parse HEAD)"; COMMIT="$(git rev-parse --short=12 HEAD)"
DIRTY=0; { git diff --quiet && git diff --cached --quiet && [ -z "$(git ls-files -o --exclude-standard cmd internal install test docs go.mod go.sum vendor)" ]; } || DIRTY=1
[ -z "$(git status --porcelain vendor 2>/dev/null)" ] || { echo "vendor/ tiene cambios sin commit: no se construye"; exit 2; }
if [ "$DIRTY" = 1 ] && [ "${DIST_ALLOW_DIRTY:-}" != 1 ]; then echo "el árbol tiene cambios sin commit: no se construye un paquete de distribución (DIST_ALLOW_DIRTY=1 genera uno PROVISIONAL)"; exit 2; fi
STATE="limpio"; SUF=""; [ "$DIRTY" = 1 ] && { STATE="PROVISIONAL (árbol con cambios sin commit)"; SUF="-PROVISIONAL"; }
export CGO_ENABLED=0 GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.5}" GOPROXY=off GOOS=linux GOARCH=amd64
LDF="-s -w -X main.version=$VER -X main.toolVersion=$VER"
PKG="secure-executor-$VER-linux-amd64$SUF"; R="$OUT/$PKG"; TAR="$OUT/$PKG.tar.gz"
rm -rf "$R" "$TAR"; mkdir -p "$R/linux-amd64" "$R/tools" "$R/systemd" "$R/config-templates" "$R/docs" "$R/licenses"
BINS="secure-executor secure-exec secure-exec-admin secure-executor-ctl"
for spec in secure-executor:./cmd/executor secure-exec:./cmd/cli secure-exec-admin:./cmd/admin secure-executor-ctl:./cmd/secexctl; do
  "$GO" build -mod=vendor -trimpath -buildvcs=false -ldflags "$LDF" -o "$R/linux-amd64/${spec%%:*}" "${spec#*:}"
done
SRCSUM=$(git ls-files -co --exclude-standard -- cmd internal go.mod go.sum vendor | sort | xargs sha256sum | sha256sum | cut -d' ' -f1)
CTL="$R/linux-amd64/secure-executor-ctl"

# instalador, guías, herramientas, plantillas
cp install/dist-install.sh "$R/install.sh"; chmod 0755 "$R/install.sh"
cp install/worker-setup.sh "$R/tools/"; chmod 0755 "$R/tools/"*.sh
cp docs/distribucion/INSTALL-GUIDE.md docs/distribucion/UPDATE.md docs/distribucion/ROLLBACK.md docs/distribucion/MODO-DIRECTO.md "$R/docs/"
cp docs/v0.3.0/postgres-roles-minimos.sql "$R/docs/"
mkdir -p "$R/skill"; cp -r skill/brevo skill/db "$R/skill/"
"$CTL" print-unit > "$R/systemd/secure-executor.service.reference"      # referencia: el instalador genera y valida la unidad real
cp install/dist-templates/README.txt "$R/config-templates/README.txt"
( cd "$R/config-templates" && "$CTL" connection propose --alias lab-pg --engine postgresql --project demo --env dev --host 127.0.0.1 --port 5432 \
    --database labdb --read-user lab_reader --write-user lab_writer --tls-mode disable --out connection-proposal.lab-pg.example.json >/dev/null )
# licencias de las dependencias vendorizadas (texto íntegro) + inventario
: > "$R/licenses/DEPENDENCIES.txt"
while read -r _ mod ver; do
  [ -n "$mod" ] || continue; d="vendor/$mod"; lic=$( { ls "$d"/LICENSE* "$d"/COPYING* 2>/dev/null || true; } | head -1)
  echo "$mod $ver — $( [ -n "$lic" ] && head -1 "$lic" | tr -d '\r' || echo 'SIN LICENCIA EN EL VENDOR')" >> "$R/licenses/DEPENDENCIES.txt"
  [ -n "$lic" ] && cp "$lic" "$R/licenses/$(echo "$mod" | tr '/' '_').LICENSE"
  [ ! -f "$d/NOTICE" ] || cp "$d/NOTICE" "$R/licenses/$(echo "$mod" | tr '/' '_').NOTICE"   # Apache-2.0 §4(d)
done < <(grep '^# ' vendor/modules.txt)
for f in NOTICE THIRD_PARTY_NOTICES.md; do [ ! -f "$f" ] || cp "$f" "$R/licenses/$f"; done
for m in net text; do [ ! -f "vendor/golang.org/x/$m/PATENTS" ] || cp "vendor/golang.org/x/$m/PATENTS" "$R/licenses/golang.org_x_$m.PATENTS"; done
if [ -f LICENSE ]; then cp LICENSE "$R/licenses/SECURE-EXECUTOR.LICENSE"; LICNOTE="$(grep -qi 'apache license' LICENSE && echo 'Apache License 2.0 (texto íntegro en licenses/SECURE-EXECUTOR.LICENSE)' || echo 'LICENCIA propia incluida')"; else echo "(el proyecto aún no declara licencia propia)" > "$R/licenses/SECURE-EXECUTOR.LICENSE"; LICNOTE="SIN licencia propia declarada: no redistribuir sin decisión del propietario"; fi
echo "$VER" > "$R/VERSION"

BH=""; for b in $BINS; do BH="$BH$(sha256sum "$R/linux-amd64/$b" | cut -d' ' -f1)  linux-amd64/$b
"; done
cat > "$R/MANIFEST.txt" <<EOT
Secure Executor — distribución $VER (linux/amd64) — PRERELEASE, NO ES UNA VERSIÓN ESTABLE
Estado del árbol fuente: $STATE
Commit fuente: $FULL
Huella del código fuente (cmd, internal, go.mod, go.sum, vendor): $SRCSUM
Compilado con: $("$GO" version)
Banderas: -mod=vendor -trimpath -buildvcs=false -ldflags "$LDF"  (CGO_ENABLED=0 GOOS=linux GOARCH=amd64)
Licencia: $LICNOTE
Ejecutables (SHA-256):
$(printf '%s' "$BH" | sed 's/^/  /')
Versión informada: secure-exec y secure-executor-ctl ($VER). El daemon y secure-exec-admin no informan versión: se identifican por su SHA-256.
NO incluye: credenciales, cuentas, conexiones, políticas, respaldos, arm64, ni nada del host de desarrollo.
EOT
( cd "$R" && find . -type f ! -name SHA256SUMS | sort | sed 's|^\./||' | xargs sha256sum > SHA256SUMS )

# higiene: nada personal ni secreto en lo empaquetado
if grep -rIlE -e '/home/sli[m]|/Documento[s]/|lumi[n]a|-----BEGIN [A-Z ]*PRIVATE KEY-----|xkeysib-|xsmtpsib-' "$R" >/dev/null 2>&1; then
  echo "el paquete contiene datos personales o posibles secretos:"; grep -rIlE -e '/home/sli[m]|/Documento[s]/|lumi[n]a|-----BEGIN [A-Z ]*PRIVATE KEY-----|xkeysib-|xsmtpsib-' "$R" | sed "s|^$R/||"; exit 1; fi
for b in $BINS; do if grep -aq '/home/sli[m]\|/Documento[s]/' "$R/linux-amd64/$b"; then echo "ruta personal incrustada en $b"; exit 1; fi; done
[ -z "$(find "$R" -type l)" ] || { echo "el paquete contiene enlaces simbólicos"; exit 1; }

tar -C "$OUT" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - "$PKG" | gzip -n -9 > "$TAR"
( cd "$OUT" && sha256sum "$PKG.tar.gz" > "$PKG.tar.gz.sha256" )
# verificación de lo realmente empaquetado (extrae el tarball)
V="$(mktemp -d)"; trap 'rm -rf "$V"' EXIT; tar -xzf "$TAR" -C "$V"
( cd "$V/$PKG" && sha256sum -c --quiet SHA256SUMS ) || { echo "el manifiesto no verifica el paquete extraído"; exit 1; }
diff <(cd "$V/$PKG" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | sort) <(awk '{print $2}' "$V/$PKG/SHA256SUMS" | sort) >/dev/null || { echo "el manifiesto no es la lista exacta de archivos"; exit 1; }
[ "$("$V/$PKG/linux-amd64/secure-executor-ctl" version)" = "$VER" ] || { echo "la versión del ctl empaquetado no es $VER"; exit 1; }
[ "$("$V/$PKG/linux-amd64/secure-exec" version)" = "secure-exec $VER" ] || { echo "la versión de secure-exec empaquetado no es $VER"; exit 1; }
file -b "$V/$PKG/linux-amd64/secure-executor" | grep -q 'x86-64' || { echo "arquitectura inesperada"; exit 1; }
echo "paquete: $TAR"
echo "tarball SHA-256: $(sha256sum < "$TAR" | cut -d' ' -f1)"
echo "secure-executor-ctl SHA-256: $(sha256sum < "$CTL" | cut -d' ' -f1)"
echo "commit: $COMMIT ($STATE)"
