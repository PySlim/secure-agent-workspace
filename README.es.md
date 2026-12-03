# Secure Executor (resumen en español)

> **Prerelease (`ws` 0.4.0-rc5; instalación de sistema 0.3.0-rc3). Sin auditoría externa, no estable, no apto para producción.** Use bases de datos y cuentas de prueba.

Secure Executor permite que un agente de IA (p. ej. Claude Code) trabaje con servicios externos **sin recibir nunca sus credenciales**. Un daemon local custodia las credenciales, expone una API estrecha por socket Unix y convierte cada escritura en una operación **preparada** que un operador humano aprueba desde otra identidad.

Separa: identidad del agente · credenciales del servicio · permisos de lectura · preparación de cambios · aprobación administrativa · ejecución controlada.

**Capacidades:** Brevo (lectura; escrituras de plantillas con aprobación), PostgreSQL (lectura acotada y DML estructurado con aprobación, sin DDL), Oracle (solo lectura), política por identidad y conexión, auditoría, respaldo, rollback y `doctor`.

**Seguridad:** la aprobación humana solo es una barrera si el agente no puede llegar a root. Un agente bajo un usuario con `sudo`, `wheel` o `docker` (riesgo **R1**) puede saltarse la separación. El instalador crea una identidad dedicada (`claude-worker`) y se niega a continuar si tiene grupos privilegiados. Que una terminal sea interactiva no prueba por sí solo que haya un humano.

**Vía recomendada: `ws`.** Un único binario que ejecuta Claude Code en un contenedor Podman sin root por proyecto, con secure-executor en otro contenedor y un proxy de salida con lista de dominios; sin root ni systemd. Requiere Podman sin root (en macOS y Windows, `podman machine`); solo está probado en Linux amd64. Instalación desde una release (`install.sh` o `install.ps1`, comprueban el SHA-256) y luego `ws doctor`, `ws init`, `ws start`, `ws project add`, `ws claude PROYECTO`. Para actualizar: `ws upgrade` (cambia el binario, baja las imágenes nuevas y pregunta antes de cortar sesiones abiertas). Guía: [workspace/README.md](workspace/README.md); auditoría y resolución de problemas: [workspace/TROUBLESHOOTING.es.md](workspace/TROUBLESHOOTING.es.md).

**Alternativa: instalación de sistema.** **Requisitos:** Linux x86_64, systemd ≥ 250, root. Ubuntu 24.04 y Arch/Manjaro reconocidos; la validación limpia en una segunda máquina sigue pendiente.

**Instalación y uso:** [docs/distribucion/INSTALL-GUIDE.md](docs/distribucion/INSTALL-GUIDE.md) (verificar SHA-256 → `install.sh --dry-run` → `--install` → `--verify`). Rollback: [docs/distribucion/ROLLBACK.md](docs/distribucion/ROLLBACK.md).

Documentación en inglés: [README.md](README.md). Contribuciones: [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilidades: [SECURITY.md](SECURITY.md). Licencia: Apache-2.0 ([LICENSE](LICENSE)).
