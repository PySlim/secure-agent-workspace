# AWS: escrituras amplias fuera de producción
Date: 2026-11-28 · Branch/PR: aws-broad-writes, aws-skill-ssm-output / #9, #10 · Status: done

## Context
Paso 1 de «Environments (proposed)» del documento de diseño: en dev/qa el agente necesita escribir en AWS con la
misma libertad que el usuario de escritura de una BD, sin enumerar cada operación.

## Done
- `allowed_writes: ["*"]`: cualquier operación que no sea de lectura. Siguen bloqueadas aunque el rol lo permita:
  IAM, STS, KMS, Secrets Manager, Organizations, account, SSO, RAM y las lecturas de secretos.
- `ws project plan` avisa de `*`; la revisión del ejecutor lo muestra explícitamente.
- `examples/aws-iam`: `writes = { qa = ["*"] }` + `write_policy_arns`; el rol de escritura recibe una denegación
  explícita de IAM (incl. `iam:PassRole`), organización, SSO y lecturas de secretos.
- Skill `aws` (#10): comandos en EC2 con `ssm send-command`; cómo encontrar el CommandId (comentario único +
  `InvokedAfter`, porque `list-commands` no ordena por fecha).

## Decisions
- Producción nunca tiene rol de escritura: el `*` solo es aceptable porque el entorno es desechable.
- La lista de servicios bloqueados vive en el ejecutor, no solo en IAM: defensa en profundidad si una política se
  escribe mal.

## Pending
- Riesgo asumido: con `ssm send-command` el agente ejecuta como root en la instancia y hereda su perfil de
  instancia; el límite real incluye ese rol (si lee parámetros cifrados, el agente puede alcanzarlos).
- Paso 2 de ambientes (un workspace por proyecto y ambiente) sin empezar.
