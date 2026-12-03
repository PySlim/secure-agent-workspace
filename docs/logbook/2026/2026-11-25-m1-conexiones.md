# Conexiones por manifiesto (M1)
Date: 2026-11-25 · Branch/PR: m1-monorepo / #1 · Status: done

## Context
Configurar conexiones era lo más costoso para un dev: muchas opciones, CA a mano y sin forma de borrar una conexión.

## Done
- Monorepo: el lanzador `claude-workspace` pasa a `workspace/`; `ws` reescrito en Go (`cmd/ws`, `internal/ws`).
  Los comandos aún no portados siguen en el bash `workspace/ws`.
- `.claude-ws.yaml` en cada repo de proyecto, con conexiones sin secretos y perfiles `read`, `write` y
  `write-auto`, más migraciones. `ws manifest check` y `ws project plan|add OWNER/REPO`.
- `connection remove` y `connection list --json` en secexctl; `ws conn rm`; CA regionales de RDS en la imagen del
  ejecutor; propuesta de conexión con `--enable` / `--grant-agent` (una revisión y una confirmación).
- Prueba de principio a fin con un PostgreSQL desechable: alta, lectura, escritura con `ws approve` y borrado sin rastro.

## Decisions
- El manifiesto se lee **del remoto** (rama por defecto, con CODEOWNERS), nunca de la copia del contenedor, porque
  el agente puede editarla. Los aumentos de permisos se resaltan en el plan.
- Un cambio de destino o de credenciales es un **conflicto** que resuelve una persona: nunca se aplica solo.
- `ws` en Go para tener un único binario en Linux, Windows y macOS (sobre podman machine).

## Pending
- Proteger la rama por defecto de los repos de proyecto: en repos privados con el plan gratuito no está disponible.
