# Proyectos: un workspace y una identidad por proyecto (M2)
Date: 2026-11-26 · Branch/PR: m2-proyectos, token-por-proyecto / #3, #4 · Status: done

## Context
Muchos proyectos, cada uno con sus bases. Un único workspace mezclaba permisos e historial de Claude entre proyectos.

## Done
- Cada proyecto tiene su contenedor, sus volúmenes, su uid (1001, 1002…) y su identidad `claude-<proyecto>`. El
  ejecutor y el proxy de salida se comparten.
- `identity.register-container` / `revoke` en secexctl. `grant_identity` en las propuestas.
  `ws project add|list|rm|recreate` y `ws claude|shell [PROYECTO]`; `ws status` por proyecto.
- Migración del workspace único con `--adopt-legacy`: conserva los volúmenes y retira la identidad antigua.
- Token de GitHub por proyecto (`ws secret github PROYECTO`), con aviso de caducidad en `ws status`.

## Decisions
- **Identidad por uid** y no un socket por workspace: el ejecutor ya identifica por `SO_PEERCRED` y, sin
  capacidades, el agente no puede cambiar de uid.
- **Sesión de Claude por proyecto:** compartir `~/.claude` filtraría el historial y la memoria entre proyectos.
- Token por proyecto: limita a qué repos llega cada agente en GitHub.

## Pending
- El proxy de salida sigue compartido entre proyectos.
