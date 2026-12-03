#!/bin/sh
# Aplica examples/aws-iam con TUS credenciales de administrador, usando el OpenTofu de la imagen runner de ws (no hace falta
# instalar Terraform). Ejecútelo usted en SU terminal, nunca desde un agente.
#
#   examples/aws-iam/apply.sh PERFIL VARIABLES.tfvars [plan|apply|output|key|destroy]
#
#   plan     (por omisión) muestra lo que se crearía
#   apply    lo crea (pide confirmación)
#   output   muestra los ARN y el id de la clave (nada secreto)
#   key      muestra la CLAVE SECRETA del usuario del ejecutor, para teclearla al dar de alta la conexión.
#            Úselo solo en una terminal propia: no lo pegue en ningún chat ni lo ejecute dentro de un agente.
#
# Las credenciales del perfil van a un archivo temporal 0600 que se borra al terminar. El estado (que contiene la clave del
# ejecutor) queda en ${WS_IAM_DIR:-~/.local/share/claude-ws/aws-iam}, fuera del repositorio, con permisos 0700.
set -eu
profile=${1:?uso: apply.sh PERFIL VARIABLES.tfvars [plan|apply|output|key|destroy]}
vars=${2:?falta el archivo de variables (.tfvars)}
action=${3:-plan}
here=$(cd "$(dirname "$0")" && pwd)
work=${WS_IAM_DIR:-$HOME/.local/share/claude-ws/aws-iam}
image=${WS_RUNNER_IMAGE:-localhost/${WS_NAME:-claude-ws}-runner:latest}

podman image exists "$image" || { echo "falta la imagen $image: ws build runner" >&2; exit 1; }
[ -f "$vars" ] || { echo "no existe $vars" >&2; exit 1; }
mkdir -p "$work" && chmod 700 "$work"
cp "$here/main.tf" "$work/main.tf"
cp "$vars" "$work/vars.tfvars"

envf=$(mktemp) && chmod 600 "$envf"
trap 'rm -f "$envf"' EXIT INT TERM
aws configure export-credentials --profile "$profile" --format env-no-export >"$envf"
region=$(aws configure get region --profile "$profile" || true)
[ -n "$region" ] && printf 'AWS_REGION=%s\n' "$region" >>"$envf"

tofu() {
  podman run --rm -i $( [ -t 0 ] && echo -t ) --userns=keep-id --user "$(id -u):$(id -g)" --cap-drop ALL \
    --security-opt no-new-privileges --env-file "$envf" -e HOME=/w/.home -e TF_DATA_DIR=/w/.terraform \
    -v "$work:/w" -w /w --entrypoint tofu "$image" "$@"
}

tofu init -input=false -no-color >/dev/null </dev/null
case "$action" in
  plan)    tofu plan -var-file=vars.tfvars ;;
  apply)   tofu apply -var-file=vars.tfvars ;;
  destroy) tofu destroy -var-file=vars.tfvars ;;
  output)  tofu output account_id; tofu output state_bucket; tofu output access_key_id; tofu output read_role_arns; tofu output deploy_role_arns ;;
  key)     echo "CLAVE SECRETA (no la pegue en ningún chat):" >&2; tofu output -raw secret_access_key; echo ;;
  *)       echo "acción desconocida: $action" >&2; exit 2 ;;
esac
