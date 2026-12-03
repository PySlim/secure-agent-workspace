# Segundo proyecto: manifest init, ayuda única y volúmenes
Date: 2026-11-28 · Branch/PR: ws-manifest-init, ws-fix-volume-owner / #11, #12 · Status: done

## Context
Al dar de alta un segundo proyecto en la misma máquina aparecieron un fallo real y varios problemas de uso.

## Done
- `ws manifest init`: escribe `.claude-ws.yaml` desde el `origin` de los clones locales (sin red ni token);
  descarta credenciales incrustadas en la URL; no sobrescribe sin `--force` ni hace commit.
- `ws help`: una sola ayuda generada en Go (también en Windows); una prueba exige que cada comando aparezca.
- Fallo de volúmenes: en un proyecto nuevo el agente no podía escribir en `/home/claude` ni `/workspace`.
- Una sola lista de pasos para empezar un proyecto (`ws.StartSteps`), reutilizada en la ayuda, el manifiesto
  generado y el README.
- `project add` pide el token antes de clonar; un repo que falla no detiene los demás; el workspace recibe
  `WS_PROJECT` y `WS_REPOS`.

## Decisions
- Causa del fallo: mientras un volumen está vacío, Podman le copia en cada montaje el dueño del directorio de la
  imagen (uid 1000), deshaciendo el chown. Se preparan los volúmenes montándolos en sus rutas reales y se deja un
  marcador `.claude-ws-volume`.
- `manifest init` trabaja solo con datos locales para que funcione antes de tener el token del proyecto.

## Pending
- none
