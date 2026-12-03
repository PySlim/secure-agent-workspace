#!/usr/bin/env bash
# DIST-001 — laboratorio de ACEPTACIÓN en una VM Linux limpia con systemd real (Arch Linux o Ubuntu 24.04). Sin servicios externos reales:
# PostgreSQL local desechable y una clave Brevo FICTICIA generada aquí (nunca se contacta Brevo). Como root, en una VM desechable:
#   bash test/dist001/lab-systemd.sh TARBALL.tar.gz CTL_SHA256         fase 1
#   systemctl reboot
#   bash test/dist001/lab-systemd.sh --after-reboot                    fase 2 (persistencia, rollback, uninstall)
# Requisitos previos: PostgreSQL en marcha con auth por contraseña en 127.0.0.1, y los comandos sudo, psql, openssl, script (ver docs/distribucion/ARCH-VALIDATION.md).
set -u
export LC_ALL=C; PASS=0; FAIL=0; LOG=/root/dist001-lab.log
ck(){ if [ "$2" = 0 ]; then PASS=$((PASS+1)); echo "PASS $1" | tee -a "$LOG"; else FAIL=$((FAIL+1)); echo "FAIL $1" | tee -a "$LOG"; fi; }
as_agent(){ sudo -n -u claude-worker -H -- "$@"; }
pg(){ sudo -n -u postgres psql -qtA "$@"; }
propose(){ local out="$1"; shift; secure-executor-ctl change propose "$@" --out "$out" > "$out.txt" 2>&1; cat "$out.txt" >> "$LOG"; }
phrase(){ grep -oE 'APPLY [^ ]+ [^ ]+ [0-9a-f]{8}' "$1.txt" | head -1; }     # frase exacta que muestra «change propose»
apply(){ printf '%s\n' "$(phrase "$1")" | script -qec "secure-executor-ctl change apply --proposal $1 --restart" /dev/null >>"$LOG" 2>&1; }
[ "$(id -u)" = 0 ] || { echo "ejecute como root"; exit 2; }
for c in sudo psql openssl script systemctl; do command -v "$c" >/dev/null || { echo "falta el comando $c (ver los requisitos previos)"; exit 2; }; done
if [ "${1:-}" = --after-reboot ]; then
  : >> "$LOG"
  systemctl is-active --quiet secure-executor; ck "R01 el servicio vuelve a estar activo tras el reinicio de la VM" $?
  systemctl is-enabled --quiet secure-executor; ck "R02 el servicio está habilitado para el arranque" $?
  as_agent secure-exec health >>"$LOG" 2>&1; ck "R03 el agente alcanza el servicio tras el reinicio" $?
  /root/secex/*/install.sh --verify >>"$LOG" 2>&1; ck "R04 install.sh --verify tras el reinicio" $?
  as_agent secure-exec db query --connection lab-pg --file /home/claude-worker/lab/read.sql >>"$LOG" 2>&1; ck "R05 la lectura sigue funcionando tras el reinicio" $?
  /root/secex/*/install.sh --rollback --list >>"$LOG" 2>&1; ck "R06 rollback --list" $?
  secure-executor-ctl uninstall >>"$LOG" 2>&1; ck "R07 uninstall (conserva credenciales y estado)" $?
  [ -d /etc/secure-executor/credentials ]; ck "R08 las credenciales se conservan tras uninstall" $?
  [ ! -e /usr/local/libexec/secure-executor ]; ck "R09 el ejecutable del daemon fue retirado" $?
  echo "RESULTADO (fase 2): $PASS pasan, $FAIL fallan — registro en $LOG"; [ "$FAIL" = 0 ]; exit $?
fi
: > "$LOG"
TB="$(realpath "${1:?tarball}")"; CTLSHA="${2:?sha256 de secure-executor-ctl (referencia independiente)}"
[ "$(sha256sum < "$TB" | cut -d' ' -f1)" != "" ] || exit 2
install -d -m 700 /root/secex && tar -xzf "$TB" -C /root/secex && PK="$(echo /root/secex/*/)"; cd "$PK" || exit 2
[ ! -e /usr/local/sbin/secure-executor-ctl ]; ck "L00 la VM es limpia (sin instalación previa)" $?
getent passwd claude-worker >/dev/null; [ $? -ne 0 ]; ck "L01 no existen aún las identidades del producto" $?
./install.sh --dry-run --expect-sha256 "$CTLSHA" --approver root >>"$LOG" 2>&1; ck "L02 dry-run" $?
./install.sh --install --expect-sha256 "$CTLSHA" --approver root >>"$LOG" 2>&1; ck "L03 instalación desde cero" $?
for u in brevo-svc claude-worker; do getent passwd $u >/dev/null; ck "L04 usuario $u creado" $?; done
id -nG claude-worker | tr ' ' '\n' | grep -qxE 'wheel|sudo|docker|adm|root'; [ $? -ne 0 ]; ck "L05 claude-worker sin wheel/sudo/docker/adm/root" $?
sudo -n -l -U claude-worker 2>&1 | grep -qiE 'not allowed|may not run'; ck "L06 claude-worker sin permisos sudo" $?
as_agent sudo -n true >/dev/null 2>&1; [ $? -ne 0 ]; ck "L07 claude-worker no puede usar sudo" $?
as_agent test -r /etc/secure-executor/accounts.json 2>/dev/null; [ $? -ne 0 ]; ck "L08 claude-worker no lee la configuración" $?
./install.sh --verify --expect-sha256 "$CTLSHA" >>"$LOG" 2>&1; ck "L09 install.sh --verify" $?
systemctl is-active --quiet secure-executor; [ $? -ne 0 ]; ck "L10 el servicio queda inactivo sin cuentas (configuración pendiente)" $?
./install.sh --install --expect-sha256 "$CTLSHA" >>"$LOG" 2>&1; [ $? -eq 4 ]; ck "L11 reinstalar se niega sin modificar" $?
# --- PostgreSQL desechable ---
PW_R="$(openssl rand -hex 16)"; PW_W="$(openssl rand -hex 16)"
pg -c "CREATE DATABASE labdb" -c "CREATE ROLE lab_reader LOGIN PASSWORD '$PW_R' NOSUPERUSER" -c "CREATE ROLE lab_writer LOGIN PASSWORD '$PW_W' NOSUPERUSER" >>"$LOG" 2>&1; ck "L12 base y roles de laboratorio creados" $?
pg -d labdb -c "CREATE TABLE public.w_items(id int primary key, cantidad int)" -c "INSERT INTO public.w_items VALUES (1,10)" \
  -c "GRANT USAGE ON SCHEMA public TO lab_reader, lab_writer" -c "GRANT SELECT ON public.w_items TO lab_reader" -c "GRANT SELECT,UPDATE ON public.w_items TO lab_writer" >>"$LOG" 2>&1; ck "L13 tabla de laboratorio y privilegios mínimos" $?
install -d -m 700 /root/lab; printf '%s' "$PW_R" > /root/lab/r; printf '%s' "$PW_W" > /root/lab/w
printf 'xkeysib-%s-LAB-FICTICIA' "$(openssl rand -hex 32)" > /root/lab/brevo-ficticia; chmod 600 /root/lab/*
# archivos de entrada del agente: legibles SOLO por claude-worker (nunca bajo /root)
install -d -m 700 -o claude-worker -g claude-worker /home/claude-worker/lab; AL=/home/claude-worker/lab
w(){ printf '%s\n' "$2" > "$AL/$1"; chown claude-worker:claude-worker "$AL/$1"; chmod 600 "$AL/$1"; }
w read.sql 'select cantidad from public.w_items where id=1'
w bad.sql 'update public.w_items set cantidad=99'
w change.json '{"op":"update","schema":"public","table":"w_items","set":{"cantidad":11},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}'
secure-executor-ctl account add --alias main --key-file /root/lab/brevo-ficticia --apply >>"$LOG" 2>&1; ck "L20 account add (clave ficticia; no se contacta Brevo)" $?
secure-executor-ctl connection add --alias lab-pg --engine postgresql --project demo --env dev --host 127.0.0.1 --port 5432 --database labdb \
  --read-user lab_reader --read-password-file /root/lab/r --write-user lab_writer --write-password-file /root/lab/w --tls-mode disable --apply >>"$LOG" 2>&1; ck "L21 connection add lab-pg" $?
secure-executor-ctl connection list 2>&1 | grep -q 'enabled=false'; ck "L21b el conector nace DESHABILITADO" $?
find /etc/secure-executor/credentials -type f -printf '%u:%a\n' | sort -u | grep -qvx 'root:600'; [ $? -ne 0 ]; ck "L22 todas las credenciales son root:root 0600" $?
find /etc/secure-executor/credentials -type f | grep -q .; ck "L22b existen credenciales de laboratorio" $?
propose /root/lab/m.json migrate-v2; apply /root/lab/m.json; ck "L23 migrar la política a v2 (frase con hash)" $?
propose /root/lab/e.json enable --alias lab-pg; apply /root/lab/e.json; ck "L24 habilitación explícita del conector" $?
sleep 2; AG=claude-worker
as_agent secure-exec db query --connection lab-pg --file $AL/read.sql >>"$LOG" 2>&1; [ $? -ne 0 ]; ck "L30 sin permiso concedido: la lectura del agente se rechaza" $?
propose /root/lab/g.json grant --alias lab-pg --identity "$AG" --ops test,schemas,tables,columns,query; apply /root/lab/g.json; ck "L31 conceder lectura (frase con hash)" $?
sleep 2; as_agent secure-exec db query --connection lab-pg --file $AL/read.sql >>"$LOG" 2>&1; ck "L32 lectura permitida" $?
as_agent secure-exec db query --connection lab-pg --file $AL/bad.sql >>"$LOG" 2>&1; [ $? -ne 0 ]; ck "L33 una escritura por el canal de lectura se rechaza" $?
[ "$(pg -d labdb -c 'select cantidad from public.w_items where id=1')" = 10 ]; ck "L33b los datos siguen intactos" $?
as_agent secure-exec db change prepare --connection lab-pg --file $AL/change.json >>"$LOG" 2>&1; [ $? -ne 0 ]; ck "L34 preparar sin el permiso 'change': rechazado" $?
propose /root/lab/g2.json grant --alias lab-pg --identity "$AG" --ops change; apply /root/lab/g2.json; sleep 2
OUT="$(as_agent secure-exec db change prepare --connection lab-pg --file $AL/change.json 2>&1)"; echo "$OUT" >> "$LOG"; OPID="$(echo "$OUT" | grep -oE '[0-9a-f]{32}' | head -1)"
[ -n "$OPID" ]; ck "L35 preparar escritura (queda pendiente)" $?
[ "$(pg -d labdb -c 'select cantidad from public.w_items where id=1')" = 10 ]; ck "L36 preparar NO modificó los datos" $?
printf 'approve 000000000000\n' | script -qec "sudo -n -u claude-worker -H -- secure-exec-admin db-operations approve $OPID" /dev/null >>"$LOG" 2>&1
[ "$(pg -d labdb -c 'select cantidad from public.w_items where id=1')" = 10 ]; ck "L37 el agente NO puede aprobar (los datos siguen intactos)" $?
HH="$(secure-exec-admin db-operations show "$OPID" 2>&1 | grep -oE '[0-9a-f]{64}' | head -1 | cut -c1-12)"
printf 'approve %s\n' "$HH" | script -qec "secure-exec-admin db-operations approve $OPID" /dev/null >>"$LOG" 2>&1; ck "L38 aprobación por la identidad administrativa separada (root)" $?
sleep 2; [ "$(pg -d labdb -c 'select cantidad from public.w_items where id=1')" = 11 ]; ck "L39 la escritura aprobada se ejecutó" $?
echo "Reinicie la VM (systemctl reboot) y ejecute: bash test/dist001/lab-systemd.sh --after-reboot"
echo "RESULTADO (fase 1): $PASS pasan, $FAIL fallan — registro en $LOG"; [ "$FAIL" = 0 ]
