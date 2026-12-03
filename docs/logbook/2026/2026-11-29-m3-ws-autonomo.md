# M3: ws autónomo en Go, release local e instaladores
Date: 2026-11-29 · Branch/PR: m3-ws-autonomo / #13 · Status: done

## Context
Para que cualquier dev lo instale sin Go ni clonar el repo, y en Windows/macOS, `ws` tenía que dejar de depender
del lanzador bash y de construir las imágenes localmente.

## Done
- `ws` es un único binario Go (linux, darwin, windows; amd64 y arm64); `workspace/ws` (bash) eliminado.
- Nuevos: `ws doctor` (podman, rootless, subuid, cgroups, crun, disco, git, gh, `podman machine`), `ws init [--yes]`,
  `ws pull` (imágenes fijadas por digest en el binario vía `-ldflags`), `ws build` desde un clon (`git archive`,
  nunca cambios sin commit).
- `install/release-ws.sh VERSIÓN [--push]`: imágenes en ghcr.io, binarios para 6 SO/arquitecturas, `SHA256SUMS`,
  notas; imprime `gh release create` sin ejecutarlo. `install/ws/install.sh` e `install.ps1` comprueban el sha256.
- La etapa de compilación del ejecutor lleva la etiqueta `claude-ws.image` (antes dejaba ~1 GB huérfano por build).

## Decisions
- Se retiran el workspace único, el token compartido, `host-setup` y el modo host: un solo camino que mantener.
- Imágenes por omisión desde ghcr.io fijadas por digest; `ws build` local solo para desarrollo (sin `go:embed` de
  los contextos de imagen, que inflaría el binario).
- Release desde la máquina del mantenedor: la CI de GitHub no arranca por la facturación de la cuenta.
- Imágenes solo amd64: `archlinux:base` no existe para arm64 (en Mac M-series van emuladas).

## Pending
- `install.ps1` y los binarios de Windows/macOS sin probar en máquinas reales.
