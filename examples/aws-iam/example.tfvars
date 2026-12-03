# Copie este archivo fuera del repositorio, ajústelo y aplíquelo:  examples/aws-iam/apply.sh PERFIL MIS-VARIABLES.tfvars apply
region              = "us-east-1"
create_state_bucket = true # bucket ACCOUNT-ws-tf-state (privado, versionado, cifrado)
projects = {
  acme = {
    envs           = ["qa"]
    terraform_envs = ["qa"]
    # empiece con lo mínimo que gestiona el código del proyecto; aquí, solo SQS
    deploy_policy_arns = ["arn:aws:iam::aws:policy/AmazonSQSFullAccess"]
    # escrituras amplias del agente en qa (manifiesto: allowed_writes ["*"]); sin esto, solo lectura y Terraform
    # writes            = { qa = ["*"] }
    # write_policy_arns = ["arn:aws:iam::aws:policy/PowerUserAccess"]
  }
}
