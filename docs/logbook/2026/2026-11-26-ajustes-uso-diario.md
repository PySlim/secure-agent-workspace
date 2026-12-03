# Ajustes de uso diario
Date: 2026-11-26 · Branch/PR: project-stop / #5 · Status: done

## Context
Fallos encontrados usando el workspace a diario.

## Done
- `ws project stop NOMBRE`: para solo el workspace de un proyecto.
- Migraciones PostgreSQL: `search_path` con los esquemas habilitados delante de `pg_catalog`. Antes, un `CREATE`
  sin esquema iba a `pg_catalog` y fallaba con 42501.
- `ws` borra las imágenes antiguas (etiqueta `claude-ws.image`) tras cada build y recreate.

## Decisions
- Purga automática y limitada a imágenes de `ws`, porque las huérfanas (≈2 GB cada una) llenaron el disco.

## Pending
- none
