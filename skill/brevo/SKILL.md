---
name: brevo
description: Consultar y descargar plantillas transaccionales HTML de Brevo y PREPARAR su creación o actualización (un operador humano las aprueba aparte) con la CLI segura secure-exec v0.2 multicuenta. Usar cuando el usuario pida revisar, descargar, crear o actualizar plantillas de Brevo.
---

# Plantillas Brevo (secure-exec v0.2, multicuenta)

Usa **solo** `secure-exec`. Esta Skill son instrucciones de comportamiento, **no un control de seguridad**: los límites los impone el sistema (identidad, cuentas y permisos del servidor).

## Reglas
- Nada de MCP, `curl`/sockets directos, API de Brevo, claves, variables de entorno ni archivos de credenciales o de configuración del ejecutor: no los busques, leas ni imprimas.
- Elige la cuenta **siempre** con `--account ALIAS`. No cambies de cuenta sin que el usuario lo indique. Si la cuenta no está autorizada, díselo; no pruebes otras.
- Escribir = solo **preparar**. Nunca ejecutes `secure-exec-admin`, `sudo`, aprobación ni conciliación: eso lo hace un operador, por otro canal. No intentes autoaprobar.
- Una operación **preparada no está ejecutada**. No digas que se creó o actualizó hasta que `operations status` muestre `estado=executed`.
- Si el estado es `indeterminate` o aparece `reconciliation_required`: **no reintentes** ni prepares otra igual; avisa al usuario (un operador debe conciliarla).
- No uses rutas heredadas de escritura ni `--confirm` (obsoleto). No envíes emails, contactos ni campañas, ni elimines nada.
- Pide la **aprobación explícita del usuario antes de preparar** cualquier `create` o `update`.
- Conserva intactas las variables dinámicas (`{{ ... }}`, `{% ... %}`), vínculos y estilos.
- Resume (ID, nombre, asunto, estado, resultado). No muestres el HTML completo si basta un resumen o un diff breve.

## Comandos
```bash
# Consultas (solo lectura)
secure-exec brevo accounts list
secure-exec brevo templates list --account ALIAS
secure-exec brevo templates get ID --account ALIAS --output RUTA/plantilla.html

# Preparar escritura (no escribe nada: queda PENDIENTE)
secure-exec brevo templates create --account ALIAS --file RUTA/plantilla.html --name 'Nombre' --subject 'Asunto' --sender-email 'verificado@dominio.com' --sender-name 'Nombre'
secure-exec brevo templates update ID --account ALIAS --file RUTA/plantilla.html --backup-dir RUTA/respaldos

# Operaciones propias
secure-exec brevo operations list
secure-exec brevo operations status OPID
secure-exec brevo operations cancel OPID
```
La salida es compacta; no uses `--json` salvo que haga falta.

## Flujo
1. `accounts list` y confirma con el usuario la cuenta a usar.
2. `templates list --account ALIAS`; `get` a un archivo local (con `.meta.json`).
3. Edita el archivo local. Muestra al usuario un resumen o diff breve y **pide su aprobación**.
4. Para actualizar, usa una carpeta de respaldos existente (`--backup-dir`): la CLI guarda ahí el HTML original antes de preparar. Las plantillas nuevas quedan inactivas; las activas no se modifican.
5. `create`/`update` devuelve `PENDIENTE op=… hash=…`. Informa al usuario: «Operación OPID pendiente (nada escrito). Un operador debe revisarla y aprobarla en su sesión administrativa». No ejecutes tú ese paso.
6. Cuando el usuario pregunte o tras avisar, `operations status OPID`.

## Estados (`operations status`)
| estado | qué hacer |
|---|---|
| `pending` | esperar al operador; no asumir nada |
| `executed` | confirmar el resultado (`resultado=ID`); verificar con `templates get`/`list` si se pide |
| `indeterminate` | **no reintentar**; avisar para conciliación |
| `failed`, `stale`, `expired`, `rejected`, `canceled`, `tampered` | no se ejecutó; informar la causa; preparar otra **solo si el usuario lo pide** |

## Errores
Los errores traen código y una pista (`Error: servidor HTTP 403 not_authorized: …`). Repórtalos tal cual al usuario sin intentar rodearlos (otra cuenta, otra ruta, otro usuario). `limit_exceeded`: espera o cancela operaciones propias pendientes.
