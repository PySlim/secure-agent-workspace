# AWS: salida de las escrituras devuelta al agente
Date: 2026-11-29 · Branch/PR: aws-write-output / #14 · Status: done

## Context
`aws change` no devolvía la respuesta de AWS: el agente no veía, por ejemplo, el CommandId de un `ssm send-command`
y tenía que buscarlo aparte.

## Done
- `aws change status` muestra la salida de una escritura aplicada, o el stderr de la CLI (≤ 2000 caracteres) si falló.
- `internal/awscli/output.go`: `ScrubOutput` tacha los campos con nombre de secreto (`[REDACTED]`) y mantiene los
  identificadores (`SecretArn`, `PasswordLastUsed`…); `SecretOutput` lista las operaciones cuya respuesta ES un
  secreto (`ec2 create-key-pair`, `acm export-certificate`, claves de API, tokens de RDS…): no se devuelven ni se
  guardan, y se avisa.
- Respuestas de más de 32 KiB o truncadas: no se devuelven, y se avisa.

## Decisions
- Retener por operación además de tachar por campo: hay respuestas que son material secreto entero y un filtro
  por nombre de campo no basta.
- La evidencia guardada en el ejecutor se acota y tacha igual que lo que ve el agente.

## Pending
- Algunas LECTURAS cuya respuesta es un secreto (`gamelift get-instance-access`, `ivs get-stream-key`, el
  `userData` de EC2) aún no se bloquean.
