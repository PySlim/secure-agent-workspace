#!/bin/sh
# tf-run plan|apply — /work/src: código (solo lectura) · /work/out: plan, salidas y registro (<fase>.log).
set -u
mode=${1:-}
case "$mode" in plan|apply) ;; *) echo "uso: tf-run plan|apply" >&2; exit 2 ;; esac
log=/work/out/$mode.log
exec >"$log" 2>&1
rm -rf /tmp/w && mkdir -p /tmp/w && cp -R /work/src/. /tmp/w/ && cd /tmp/w || exit 3
tofu init -input=false -no-color || exit 4
if [ "$mode" = plan ]; then
  # sin bloqueo: el rol de lectura no puede escribirlo; el apply sí bloquea
  tofu plan -input=false -no-color -lock=false -out=/work/out/plan.bin || exit 5
  tofu show -no-color /work/out/plan.bin >/work/out/plan.txt || exit 6
  tofu show -json /work/out/plan.bin >/work/out/plan.json || exit 6
else
  tofu apply -input=false -no-color /work/out/plan.bin || exit 7
fi
