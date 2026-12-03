# Actualización (prerelease)

`install.sh --install` solo hace instalaciones **nuevas** y se niega si ya existe una (no sobrescribe nada). Para actualizar:
1. Verifique el paquete nuevo igual que en la guía (pasos 1-3) y compare el SHA-256 del `secure-executor-ctl` con la referencia independiente.
2. Haga un respaldo independiente de `/etc/secure-executor` y `/var/lib/secure-executor` (como root, a un lugar que el agente no lea).
3. `secure-executor-ctl --dry-run upgrade --src <paquete>/linux-amd64` y revise el plan.
4. `secure-executor-ctl upgrade --src <paquete>/linux-amd64` (respaldo automático previo, validación de configuración con `check-config` antes de arrancar y rollback automático si falla). Conserva cuentas, políticas y credenciales; la migración de política v1→v2 es explícita (`policy migrate-v2`).
5. `./install.sh --verify`.
No hay actualización automática.
