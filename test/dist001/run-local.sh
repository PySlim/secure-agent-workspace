#!/usr/bin/env bash
# DIST-001 — pruebas LOCALES del instalador de la distribución sobre una raíz de ensayo (--root). Sin privilegios, sin systemd real,
# sin tocar el sistema. NO equivalen a la aceptación en VM (ver test/dist001/lab-systemd.sh).
#   test/dist001/run-local.sh TARBALL.tar.gz
set -u
TB="$(realpath "${1:?tarball de la distribución}")"; W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
P=0; F=0; ok(){ P=$((P+1)); printf 'PASS %s\n' "$1"; }; ko(){ F=$((F+1)); printf 'FAIL %s\n' "$1"; }
chk(){ if eval "$2"; then ok "$1"; else ko "$1"; fi; }
mkdir -p "$W/pkg"; tar -xzf "$TB" -C "$W/pkg"; PK="$(echo "$W"/pkg/*/)"; PK="${PK%/}"
CTLSHA=$(sha256sum < "$PK/linux-amd64/secure-executor-ctl" | cut -d' ' -f1)
newroot(){ local r="$W/$1"; rm -rf "$r"; mkdir -p "$r/etc"; cp /etc/os-release "$r/etc/os-release"
  printf 'root:x:0:0:root:/root:/bin/bash\nbrevo-svc:x:900:900::/nonexistent:/usr/sbin/nologin\nclaude-worker:x:1500:1500::/home/claude-worker:/bin/bash\n' > "$r/etc/passwd"
  printf 'root:x:0:\nsecure-exec:x:900:claude-worker,brevo-svc\nsecure-exec-admin:x:901:brevo-svc\nclaude-worker:x:1500:\n' > "$r/etc/group"; echo "$r"; }
tree(){ (cd "$1" && find . -mindepth 1 | sort | xargs -r -d '\n' stat -c '%n %a %s' ; find . -type f | sort | xargs -r -d '\n' sha256sum) | sha256sum | cut -d' ' -f1; }
I(){ "$PK/install.sh" "$@"; }

I --help >/dev/null 2>&1; chk "T01 --help termina con 0" '[ $? -eq 0 ]'
I >/dev/null 2>&1; chk "T02 sin modo: uso y código 2" '[ $? -eq 2 ]'
I --dry-run --bogus >/dev/null 2>&1; chk "T03 opción desconocida: código 2" '[ $? -eq 2 ]'
I --dry-run --expect-sha256 XYZ >/dev/null 2>&1; chk "T04 --expect-sha256 mal formado: código 2" '[ $? -eq 2 ]'

R=$(newroot r1); H0=$(tree "$R")
out=$(I --dry-run --root "$R" --expect-sha256 "$CTLSHA" --approver operator 2>&1); rc=$?
chk "T10 dry-run correcto (INSTALL_DRYRUN_OK, código 0)" '[ $rc -eq 0 ] && echo "$out" | grep -q INSTALL_DRYRUN_OK'
chk "T11 dry-run no escribe nada en la raíz" '[ "$(tree "$R")" = "$H0" ]'
chk "T12 dry-run no inventa credenciales ni contraseñas" '! echo "$out" | grep -qiE "password=|contraseña por defecto"'

out=$(I --install --root "$R" --expect-sha256 "$CTLSHA" --approver operator 2>&1); rc=$?
chk "T20 instalación en raíz de ensayo (INSTALL_OK)" '[ $rc -eq 0 ] && echo "$out" | grep -q "INSTALL_OK"'
chk "T21 declara configuración inicial PENDIENTE" 'echo "$out" | grep -q "CONFIGURACIÓN INICIAL PENDIENTE"'
for b in libexec/secure-executor bin/secure-exec bin/secure-exec-admin sbin/secure-executor-ctl; do chk "T22 $b root 0755" '[ "$(stat -c %a "$R/usr/local/$b")" = 755 ]'; done
chk "T23 /etc/secure-executor y credentials/ 0700" '[ "$(stat -c %a "$R/etc/secure-executor")" = 700 ] && [ "$(stat -c %a "$R/etc/secure-executor/credentials")" = 700 ]'
chk "T24 no se crean cuentas, política, conexiones ni credenciales" '[ ! -e "$R/etc/secure-executor/accounts.json" ] && [ ! -e "$R/etc/secure-executor/policy.json" ] && [ ! -e "$R/etc/secure-executor/connections.json" ] && [ -z "$(find "$R/etc/secure-executor/credentials" -type f)" ]'
chk "T25 la unidad systemd existe y no habilita nada automáticamente" '[ -f "$R/etc/systemd/system/secure-executor.service" ] && [ ! -e "$R/etc/systemd/system/multi-user.target.wants/secure-executor.service" ]'
chk "T26 los ejecutables instalados son los del paquete" 'for b in secure-executor:libexec secure-exec:bin secure-exec-admin:bin secure-executor-ctl:sbin; do cmp -s "$PK/linux-amd64/${b%%:*}" "$R/usr/local/${b#*:}/${b%%:*}" || exit 1; done'
chk "T27 sin rutas personales ni sudoers/docker en lo instalado" '! grep -rIl "/home/sli[m]" "$R/etc" 2>/dev/null | grep -q . && [ ! -e "$R/etc/sudoers.d" ]'

H1=$(tree "$R"); out=$(I --install --root "$R" --expect-sha256 "$CTLSHA" 2>&1); rc=$?
chk "T30 segunda instalación: se NIEGA (código 4)" '[ $rc -eq 4 ]'
chk "T31 segunda instalación no modifica nada (idempotente/no destructiva)" '[ "$(tree "$R")" = "$H1" ]'
out=$(I --dry-run --root "$R" 2>&1); rc=$?; chk "T32 dry-run sobre instalación previa: avisa y se niega" '[ $rc -eq 4 ] && echo "$out" | grep -q "ya existe una instalación"'
out=$(I --verify --root "$R" --expect-sha256 "$CTLSHA" 2>&1); rc=$?
chk "T40 verify tras instalar (VERIFY_OK, config pendiente como aviso)" '[ $rc -eq 0 ] && echo "$out" | grep -q VERIFY_OK'
chmod 755 "$R/etc/secure-executor"; out=$(I --verify --root "$R" 2>&1); rc=$?; chmod 700 "$R/etc/secure-executor"
chk "T41 verify detecta permisos inseguros (VERIFY_FALLO)" '[ $rc -eq 1 ] && echo "$out" | grep -q "debe ser root:root 0700"'
printf 'x' >> "$R/usr/local/bin/secure-exec"; out=$(I --verify --root "$R" 2>&1); rc=$?
chk "T42 verify detecta ejecutable instalado alterado" '[ $rc -eq 1 ] && echo "$out" | grep -q "DIFIERE del paquete"'
cp "$PK/linux-amd64/secure-exec" "$R/usr/local/bin/secure-exec"
mkdir -p "$R/etc/secure-executor/credentials"; echo x > "$R/etc/secure-executor/credentials/k"; chmod 644 "$R/etc/secure-executor/credentials/k"
out=$(I --verify --root "$R" 2>&1); rc=$?; rm -f "$R/etc/secure-executor/credentials/k"
chk "T43 verify detecta credencial con modo distinto de 0600" '[ $rc -eq 1 ] && echo "$out" | grep -q "credencial .* debe ser"'
out=$(I --rollback --root "$R" --list 2>&1); rc=$?; chk "T50 rollback --list delega en el ctl instalado" '[ $rc -eq 0 ]'

cp -a "$PK" "$W/t1"; echo 'x' >> "$W/t1/linux-amd64/secure-exec-admin"
R2=$(newroot r2); out=$("$W/t1/install.sh" --install --root "$R2" 2>&1); rc=$?
chk "T60 ejecutable manipulado: rechazado (código 3) y sin instalación" '[ $rc -eq 3 ] && [ ! -e "$R2/usr/local/bin/secure-exec-admin" ]'
cp -a "$PK" "$W/t2"; echo 'extra' > "$W/t2/linux-amd64/extra.sh"; out=$("$W/t2/install.sh" --dry-run --root "$R2" 2>&1); rc=$?
chk "T61 archivo añadido al paquete: rechazado" '[ $rc -eq 3 ]'
cp -a "$PK" "$W/t3"; rm "$W/t3/skill/db/SKILL.md"; "$W/t3/install.sh" --dry-run --root "$R2" >/dev/null 2>&1; chk "T62 archivo ausente: rechazado" '[ $? -eq 3 ]'
cp -a "$PK" "$W/t4"; ln -sf /etc/passwd "$W/t4/docs/evil"; "$W/t4/install.sh" --dry-run --root "$R2" >/dev/null 2>&1; chk "T63 enlace simbólico en el paquete: rechazado" '[ $? -eq 3 ]'
cp -a "$PK" "$W/t5"; (cd "$W/t5" && echo "0.3.0" > VERSION && sha256sum VERSION >/dev/null); "$W/t5/install.sh" --dry-run --root "$R2" >/dev/null 2>&1; chk "T64 VERSION alterada/estable: rechazada" '[ $? -eq 3 ]'
I --dry-run --root "$R2" --expect-sha256 "$(printf '0%.0s' $(seq 64))" >/dev/null 2>&1; chk "T65 --expect-sha256 distinto del ctl: rechazado" '[ $? -eq 3 ]'
out=$(I --dry-run --root "$R2" 2>&1); chk "T66 sin --expect-sha256: avisa que solo se autoverifica" 'echo "$out" | grep -q "sin --expect-sha256"'
R3=$(newroot r3); mv "$R3/usr" "$R3/usr2" 2>/dev/null; mkdir -p "$R3/real/local"; ln -s "$R3/real" "$R3/usr"
out=$(I --install --root "$R3" 2>&1); rc=$?; chk "T70 ruta destino que es un enlace simbólico: rechazada y no escribe" '[ $rc -eq 3 ] && [ -z "$(find "$R3/real" -type f)" ]'
R4=$(newroot r4); sed -i 's/^secure-exec:x:900:claude-worker,brevo-svc/secure-exec:x:900:claude-worker,brevo-svc/; s/^root:x:0:$/root:x:0:\nwheel:x:10:claude-worker\ndocker:x:970:claude-worker/' "$R4/etc/group"
out=$(I --install --root "$R4" 2>&1); rc=$?; chk "T71 el agente con wheel/docker: la instalación se NIEGA" '[ $rc -ne 0 ] && echo "$out" | grep -qiE "privilegiad" && [ ! -e "$R4/usr/local/sbin/secure-executor-ctl" ]'

chk "T80 el paquete no contiene secretos ni rutas personales" '! grep -rIlE -e "/home/sli[m]|/Documento[s]/|lumi[n]a|-----BEGIN [A-Z ]*PRIVATE KEY-----|xkeysib-" "$PK"'
chk "T81 los binarios no incrustan rutas personales" '! grep -aq "/home/sli[m]\|/Documento[s]/" "$PK"/linux-amd64/*'
chk "T82 el paquete no contiene .env, .pem, .key, respaldos ni accounts/policy/connections" '[ -z "$(find "$PK" \( -name ".env*" -o -name "*.pem" -o -name "*.key" -o -name "*.bak" -o -name "accounts.json" -o -name "policy.json" -o -name "connections.json" -o -name "backup*" \))" ]'
echo; echo "RESULTADO: $P pasan, $F fallan"; [ "$F" -eq 0 ]
