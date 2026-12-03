# Chromium sin pantalla en el workspace
Date: 2026-11-29 · Branch/PR: ws-navegador / #15 · Status: done

## Context
En un proyecto Angular el agente no podía hacer pruebas en un navegador real (CSP, foco, regiones vivas) ni leer
los resultados de la CI (403).

## Done
- La imagen del workspace instala `chromium` y fuentes; lanzador `chromium-ws` con `--no-sandbox`
  y `--disable-dev-shm-usage`; `CHROME_BIN` para Karma y Playwright; `PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1`.
- El `CLAUDE.md` del workspace explica el navegador y que `gh run` necesita el permiso **Actions: read**; la ayuda
  del token de `ws` lo pide.
- Probado con Playwright dentro del mismo confinamiento que un workspace (sin capacidades, raíz de solo lectura).

## Decisions
- Chromium del sistema y no el de Playwright: el proxy bloquea su descarga y Arch no está soportado por Playwright.
- `--no-sandbox` es aceptable: el sandbox de Chromium necesita user namespaces o setuid, que el contenedor no da a
  propósito; el aislamiento lo pone el contenedor.
- Chromium va en la imagen única (2,07 → 2,87 GB); una variante opcional `browser: true` se descartó por ahora.

## Pending
- Firefox/WebKit y auditorías con lector de pantalla quedan fuera (necesitan una persona en Windows/macOS).
