# secure-agent-workspace (resumen en español)

**Deja que Claude Code trabaje solo, sin darle tus contraseñas ni tu máquina.**

> **Prerelease (`ws` 0.4.0-rc12; instalación de sistema 0.3.0-rc3). Sin auditoría externa, no apto para producción.** Use bases de datos y cuentas de prueba.

Ejecutar un agente de IA sin diálogos de permisos es rápido, pero lo que ejecute (y cualquier inyección de prompt que lo dirija) tiene entonces tu shell, tus claves SSH, tus credenciales de la nube y las contraseñas de tus bases de datos. `ws` da a cada proyecto su propio espacio aislado:

- **Un contenedor aislado y sin root por proyecto.** Claude Code trabaja ahí sin pedir permisos; tu home, tus claves y tus otros proyectos no están dentro.
- **Sin credenciales dentro.** Las bases de datos y AWS se alcanzan a través de *secure-executor*, un contenedor aparte que guarda las credenciales. El agente le pide una operación y nunca ve una contraseña ni una clave.
- **Las escrituras te esperan.** Las lecturas se responden al momento. Las escrituras (un cambio en la base, una llamada a AWS, un `terraform apply`) las *prepara* el agente y solo se ejecutan cuando las apruebas desde tu terminal, fuera de su alcance.
- **Salida a internet por lista de dominios**, a través de un proxy.
- **Servicios de prueba e imágenes sin Docker:** bases de datos desechables junto al workspace (`services:` en el manifiesto) e imágenes construidas en tu máquina desde un commit que revisas (`ws image build`).

**Inicio rápido:** Linux (amd64 o arm64) con **Podman 4 o superior** sin root (**en Ubuntu, la 24.04 o posterior**: la 22.04 trae Podman 3.4 y no sirve). Comandos en el [README en inglés](README.md#quick-start); guía completa en español: [workspace/README.md](workspace/README.md). **En Windows:** usa **WSL2 con Ubuntu 24.04** (`wsl --install -d Ubuntu-24.04`) y sigue dentro los pasos de Linux, desde tu carpeta de Linux (`cd ~`), no desde `/mnt/c`. Probado de punta a punta en Windows Server 2025 (la base de Windows 11 24H2). Instalar WSL requiere permisos de administrador: sin ellos, pídeselo a tu equipo de IT. En una máquina limpia, el primer `wsl --install` puede instalar solo WSL: tras el reinicio que pide, ejecútalo otra vez si Ubuntu no aparece. WSL no puede abrir el navegador para `gh auth login`: abre https://github.com/login/device en Windows y escribe el código que muestra. **Windows nativo (PowerShell con `podman machine`) funciona con Podman 6.2 o posterior**, en una máquina *creada* con esa versión: las creadas con Podman 6.1 o anterior no pueden aplicar los límites de memoria y procesos de cada workspace, actualizar Podman no las cambia, y `ws doctor` pide recrearla (`podman machine rm`, `podman machine init`). Probado en Windows Server 2025 con Podman 6.2.1 hasta `ws project add` y `ws check`. Si lo pruebas en otro entorno (Windows 11 Home, ARM64, con Docker Desktop…), cuéntalo en [#9](https://github.com/PySlim/secure-agent-workspace/issues/9). Claude Code es software de Anthropic y no va en las imágenes: `ws claude` lo instala desde npm la primera vez que abre cada proyecto; su uso se rige por los términos de Anthropic.

## Cómo funciona: secure-executor

Secure Executor permite que un agente de IA (p. ej. Claude Code) trabaje con servicios externos **sin recibir nunca sus credenciales**. Un daemon local custodia las credenciales, expone una API estrecha por socket Unix y convierte cada escritura en una operación **preparada** que un operador humano aprueba desde otra identidad.

Separa: identidad del agente · credenciales del servicio · permisos de lectura · preparación de cambios · aprobación administrativa · ejecución controlada.

**Capacidades:** Brevo (lectura; escrituras de plantillas con aprobación), PostgreSQL (lectura acotada; DML estructurado y migraciones SQL con DDL, con aprobación), Oracle (solo lectura), AWS (lecturas con roles asumidos por el ejecutor; escrituras y `terraform apply` con aprobación), correo (solo lectura por IMAP de las carpetas elegidas: Gmail, Zoho u otro servidor), política por identidad y conexión, auditoría, respaldo, rollback y `doctor`.

**Seguridad:** la aprobación humana solo es una barrera si el agente no puede llegar a root. Un agente bajo un usuario con `sudo`, `wheel` o `docker` (riesgo **R1**) puede saltarse la separación. El instalador crea una identidad dedicada (`claude-worker`) y se niega a continuar si tiene grupos privilegiados. Que una terminal sea interactiva no prueba por sí solo que haya un humano.

**Vía recomendada: `ws`.** Un único binario que ejecuta Claude Code en un contenedor Podman sin root por proyecto, con secure-executor en otro contenedor y un proxy de salida con lista de dominios; sin root ni systemd. Requiere Podman sin root (en macOS, `podman machine`; en Windows, dentro de WSL2); probado en Linux amd64 y en Windows Server 2025 con WSL2. Instalación desde una release (`install.sh` o `install.ps1`, comprueban el SHA-256) y luego `ws doctor`, `ws init`, `ws start`, `ws project add`, `ws claude PROYECTO`. Para actualizar: `ws upgrade` (cambia el binario, baja las imágenes nuevas y pregunta antes de cortar sesiones abiertas). Guía: [workspace/README.md](workspace/README.md); auditoría y resolución de problemas: [workspace/TROUBLESHOOTING.es.md](workspace/TROUBLESHOOTING.es.md).

**Alternativa: instalación de sistema.** **Requisitos:** Linux x86_64, systemd ≥ 250, root. Ubuntu 24.04 y Arch/Manjaro reconocidos; la validación limpia en una segunda máquina sigue pendiente.

**Instalación y uso:** [docs/distribucion/INSTALL-GUIDE.md](docs/distribucion/INSTALL-GUIDE.md) (verificar SHA-256 → `install.sh --dry-run` → `--install` → `--verify`). Rollback: [docs/distribucion/ROLLBACK.md](docs/distribucion/ROLLBACK.md).

Documentación en inglés: [README.md](README.md). Contribuciones: [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilidades: [SECURITY.md](SECURITY.md). Licencia: Apache-2.0 ([LICENSE](LICENSE)).
