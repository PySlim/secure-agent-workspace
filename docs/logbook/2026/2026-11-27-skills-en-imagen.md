# Skills incluidas en la imagen del workspace
Date: 2026-11-27 · Branch/PR: logbook-skill / #6 · Status: done

## Context
En una máquina nueva había que copiar las skills a mano a `~/.claude/skills`. Además, Claude no tenía cómo guardar
el historial del proyecto sin releerlo entero en cada sesión.

## Done
- `skill/db` y la nueva `skill/logbook` se copian a `/etc/claude-code/.claude/skills`, la ubicación gestionada de
  Claude Code (de root y de solo lectura). `/etc/claude-code/CLAUDE.md` indica leer `docs/logbook/INDEX.md`.
- `ws` no vuelve a montar desde `WS_SKILLS` las skills que ya trae la imagen.
- La skill `logbook` define esta bitácora: índice corto más una entrada por unidad de trabajo, leídas a demanda.

## Decisions
- La bitácora va **en el repo** (compartida, versionada y revisable) y no en el volumen del workspace (personal y
  frágil). La memoria de Claude queda para las preferencias personales.
- Nada de secretos ni datos reales en la bitácora, porque git la conserva para siempre.

## Pending
- none
