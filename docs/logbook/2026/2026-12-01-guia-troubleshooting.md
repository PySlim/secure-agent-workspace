# Auditoría de un workspace, diagnóstico de AWS y guía de resolución de problemas
Date: 2026-12-01 · Branch/PR: docs-ws-troubleshooting / #21 · Status: done

## Context
El usuario quería auditar sus workspaces y averiguar por qué Claude, en uno de sus proyectos, decía que no podía
conectarse a AWS. No existía una guía con lo que deben mostrar `ws doctor`, `ws status` y `ws check`, ni con los
códigos de error de AWS y su arreglo, ni con cómo cambiar una conexión.

## Done
- Diagnóstico paso a paso: `ws status` mostró que ese proyecto no tenía ninguna conexión; `ws project plan` mostró
  la conexión AWS del manifiesto como nueva (nunca se había aplicado); `ws project add` la dio de alta y la prueba
  `sts get-caller-identity` pasó. Funciona.
- #21: `workspace/TROUBLESHOOTING.md` + `.es.md`, enlazada desde los tres README y en el CHANGELOG (Unreleased):
  auditoría en tres comandos, `podman inspect` desde el host, la cadena agente → ejecutor → conexión → clave IAM →
  rol con sus códigos reales, por qué el agente no tiene la CLI `aws`, y cómo cambiar una conexión.

## Decisions
- Guía en inglés con versión en español (rumbo open source), como el README principal.
- Cambiar de cuenta, región o rol: el plan lo marca como conflicto y nunca se cambia solo → `ws conn rm` y
  `ws project add`. Para otro entorno se recomienda un alias nuevo en vez de reemplazar.
- Códigos de AWS comprobados en el código: no existen `credential_missing` ni `connection_disabled` para AWS; son
  `credential_unavailable` y `not_authorized` (conexión inexistente, desactivada o sin permiso son indistinguibles
  a propósito).

## Pending
- La salida real de los dos `podman inspect` de la guía no se vio (no había workspaces en marcha): comprobarla con
  uno arrancado y corregir la guía si difiere.
- Ideas de UX: `ws status` podría avisar de un proyecto sin conexiones (manifiesto sin aplicar); `ws check` podría
  listar también las conexiones AWS (`secure-exec aws connections list`).
