#!/bin/sh
# Genera la configuración de tinyproxy a partir de la lista de dominios y la arranca en primer plano.
# Cada dominio permite también sus subdominios. Todo lo demás se rechaza (FilterDefaultDeny).
# WS_EXTRA_DOMAINS: dominios propios de cada dev (fijados al crear el contenedor).
# WS_PROXY_ALLOW: subred(es) cliente admitidas (la red interna del workspace).
set -eu
CONF=/run/egress/tinyproxy.conf; FILTER=/run/egress/filter
install -d -m 0755 /run/egress
: > "$FILTER"
for d in $(grep -Ev '^\s*(#|$)' /etc/egress/allowed-domains.txt) ${WS_EXTRA_DOMAINS:-}; do
  case "$d" in *[!A-Za-z0-9.-]*|.*|*..*) echo "egress: dominio ignorado (no válido): $d" >&2; continue ;; esac
  printf '(^|\\.)%s$\n' "$(printf '%s' "$d" | sed 's/\./\\./g')" >> "$FILTER"
done
[ -s "$FILTER" ] || { echo "egress: lista de dominios vacía" >&2; exit 1; }
{
  echo "User nobody"; echo "Group nobody"
  echo "Port 8888"; echo "Listen 0.0.0.0"
  echo "Timeout 600"; echo "MaxClients 200"
  echo "LogLevel Notice"; echo "DisableViaHeader Yes"
  echo "Filter \"$FILTER\""; echo "FilterType ere"; echo "FilterDefaultDeny Yes"; echo "FilterCaseSensitive No"
  echo "ConnectPort 443"
  for n in ${WS_PROXY_ALLOW:-}; do echo "Allow $n"; done
} > "$CONF"
echo "egress: $(wc -l < "$FILTER") dominio(s) permitidos; clientes: ${WS_PROXY_ALLOW:-todos}"
exec /usr/local/libexec/ws-egress-proxy -d -c "$CONF"
