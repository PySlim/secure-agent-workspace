# Dominios de salida, ws upgrade y rc3
Date: 2026-12-02 · Branch/PR: ws-domain / #26, ws-upgrade / #27, #28 · Status: done

## Context
Dos fricciones de uso. Un proyecto necesitaba dominios nuevos en el proxy de salida: había que editar
`WS_EXTRA_DOMAINS` a mano y hacer `ws recreate`, que tumba todos los workspaces abiertos. Y actualizar `ws` en otra
máquina era repetir a mano descarga, comprobación, `ws pull` y recreaciones; la segunda máquina seguía en la rc1.

## Done
- #26: `ws domain add|rm|ls`. Valida el dominio (sin esquema, puerto ni ruta), lo guarda en `WS_EXTRA_DOMAINS` y
  recrea **solo** el proxy: las sesiones siguen. `ls` muestra la lista base (leída de la imagen de egress), la propia
  y la que piden los manifiestos y aún falta. `ws project add` ofrece los `allowed_domains` del manifiesto `[Y/n]`;
  `*.dominio` se normaliza a `dominio` (el proxy ignoraba esa forma). El `CLAUDE.md` del agente: ante un 403 del
  proxy, pedir `ws domain add`. Probado con Podman real en un entorno temporal (`WS_NAME` propio, borrado).
- #27: `ws upgrade [--check] [--yes] [--version V]`. Busca la release más nueva (prereleases solo desde una
  prerelease), descarga el binario con `gh` (llega a repos privados) o HTTPS, comprueba `SHA256SUMS` y la versión que
  dice el binario, y se sustituye (el anterior queda como `ws.previous`). Luego el binario **nuevo** ejecuta
  `ws upgrade --apply`: descarga sus imágenes, recrea ejecutor y proxy, quita los workspaces parados y pregunta antes
  de recrear los que están en uso. `ws doctor` avisa de una release nueva. Probado: descarga real de la rc2 con `gh`,
  pista útil sin `gh`, `--apply` en un entorno temporal.
- #28 y release: CHANGELOG/README de la rc3; `release-ws.sh 0.4.0-rc3 --push` y prerelease privada `v0.4.0-rc3`.
  La segunda máquina pasó de rc1 a rc3 a mano (las anteriores a la rc3 no tienen `upgrade`).

## Decisions
- Un cambio de dominios recrea solo el proxy: los workspaces lo alcanzan por nombre y siguen funcionando.
- La actualización la hace el binario nuevo (`--apply`), no el viejo: así cada versión sabe recrear sus propios
  contenedores. Recrear un workspace en uso siempre se pregunta, porque corta la sesión de Claude.
- El binario lleva su repositorio grabado en la release; `ws upgrade` no lo adivina.

## Pending
- Las imágenes de ghcr.io siguen privadas: cada máquina necesita `podman login ghcr.io` (`read:packages`), y ese
  login caduca (pasó dos veces).
