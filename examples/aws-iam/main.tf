# IAM for secure-executor's AWS connections (milestone M5, tier 1).
#
# Creates, in the account you apply it to:
#   - an IAM user for the executor whose ONLY permission is assuming the roles below (its access key goes
#     into the executor with «ws conn add --engine aws», never into ~/.aws);
#   - per project and environment, a READ role (ReadOnlyAccess minus secret reads; also used by Terraform plans),
#     optionally a WRITE role (the operations you list, or «*» with managed policies such as PowerUserAccess, never
#     IAM changes, secret reads or the organization), and optionally a DEPLOY role for Terraform applies
#     («ws tf apply»: always reviewed by a person) with the policies you choose and access to the state bucket.
#
# Apply it with YOUR credentials (an administrator of the account), never from the agent:
#   cd examples/aws-iam && tofu init && tofu apply -var 'projects={acme={envs=["qa"]}}'
#   with Terraform too:  -var state_bucket=acme-tf-state \
#     -var 'projects={acme={envs=["qa"], terraform_envs=["qa"], deploy_policy_arns=["arn:aws:iam::aws:policy/PowerUserAccess"]}}'
#   broad writes in qa (ws: allowed_writes ["*"]):
#     -var 'projects={acme={envs=["qa"], writes={qa=["*"]}, write_policy_arns=["arn:aws:iam::aws:policy/PowerUserAccess"]}}'
#   tofu output -raw access_key_id ; tofu output -raw secret_access_key   # → «ws conn add», then forget them
#
# The secret access key ends up in the Terraform state: keep the state local and private, or create the key
# by hand in the console instead (create_access_key = false).

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.0" }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "executor_user" {
  type        = string
  default     = "secex-executor"
  description = "IAM user the executor authenticates as (one per developer: secex-executor-<name>)."
}

variable "create_access_key" {
  type    = bool
  default = true
}

variable "projects" {
  description = "Per project: environments, and the write operations allowed per environment (none = no write role). Production never gets a write role."
  type = map(object({
    envs   = list(string)
    writes = optional(map(list(string)), {})
    # With «*» in writes: the managed policies of the write role (e.g. PowerUserAccess). Never used in production.
    write_policy_arns = optional(list(string), [])
    # Terraform: environments with a deploy role, and the managed policies it gets (e.g. PowerUserAccess while you
    # learn what the project's code needs; narrow it afterwards). Production never gets one.
    terraform_envs     = optional(list(string), [])
    deploy_policy_arns = optional(list(string), [])
  }))
  validation {
    condition = alltrue(flatten([for p, cfg in var.projects : [for e, ws in cfg.writes :
    !contains(ws, "*") || (length(ws) == 1 && length(cfg.write_policy_arns) > 0)]]))
    error_message = "writes «*» goes alone and needs write_policy_arns (e.g. arn:aws:iam::aws:policy/PowerUserAccess)."
  }
}

variable "state_bucket" {
  type        = string
  default     = ""
  description = "S3 bucket of the Terraform state (backend \"s3\"): read roles may read it (plans), deploy roles read and write it. Create it beforehand, private and versioned."
}

variable "create_state_bucket" {
  type        = bool
  default     = false
  description = "Create the state bucket (private, versioned, encrypted). Without state_bucket it is named ACCOUNT-ws-tf-state."
}

variable "sensitive_buckets" {
  type        = list(string)
  default     = []
  description = "Buckets whose objects the read roles must not download."
}

provider "aws" {
  region = var.region
}

data "aws_caller_identity" "me" {}

locals {
  state_bucket = var.state_bucket != "" ? var.state_bucket : (var.create_state_bucket ? "${data.aws_caller_identity.me.account_id}-ws-tf-state" : "")
  pairs = flatten([for p, cfg in var.projects : [for e in cfg.envs : {
    key = "${p}-${e}", project = p, env = e, writes = lookup(cfg.writes, e, [])
  }]])
  read_roles = { for x in local.pairs : x.key => x }
  deploy_roles = { for x in local.pairs : x.key => merge(x, { policies = var.projects[x.project].deploy_policy_arns })
  if contains(var.projects[x.project].terraform_envs, x.env) && x.env != "prod" }
  deploy_attachments = merge([for k, x in local.deploy_roles : { for a in x.policies : "${k}|${a}" => { role = k, arn = a } }]...)
  write_roles        = { for x in local.pairs : x.key => x if length(x.writes) > 0 && x.env != "prod" }
  listed_write_roles = { for k, x in local.write_roles : k => x if !contains(x.writes, "*") }
  any_write_roles    = { for k, x in local.write_roles : k => merge(x, { policies = var.projects[x.project].write_policy_arns }) if contains(x.writes, "*") }
  write_attachments  = merge([for k, x in local.any_write_roles : { for a in x.policies : "${k}|${a}" => { role = k, arn = a } }]...)
  # «ecs update-service» → «ecs:UpdateService»
  actions = { for k, x in local.listed_write_roles : k => [for w in x.writes :
    "${split(" ", w)[0]}:${join("", [for part in split("-", split(" ", w)[1]) : title(part)])}"
  ] }
}

resource "aws_iam_user" "executor" {
  name = var.executor_user
  tags = { purpose = "secure-executor" }
}

resource "aws_iam_access_key" "executor" {
  count = var.create_access_key ? 1 : 0
  user  = aws_iam_user.executor.name
}

data "aws_iam_policy_document" "assume_only" {
  statement {
    actions   = ["sts:AssumeRole"]
    resources = concat([for r in aws_iam_role.read : r.arn], [for r in aws_iam_role.write : r.arn], [for r in aws_iam_role.deploy : r.arn])
  }
}

resource "aws_iam_user_policy" "assume_only" {
  name   = "assume-workspace-roles"
  user   = aws_iam_user.executor.name
  policy = data.aws_iam_policy_document.assume_only.json
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_user.executor.arn]
    }
  }
}

# ---------- read roles ----------

resource "aws_iam_role" "read" {
  for_each             = local.read_roles
  name                 = "ws-${each.key}-read"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
  tags                 = { project = each.value.project, environment = each.value.env, purpose = "secure-executor" }
}

resource "aws_iam_role_policy_attachment" "read_only" {
  for_each   = local.read_roles
  role       = aws_iam_role.read[each.key].name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

data "aws_iam_policy_document" "deny_secrets" {
  statement {
    effect = "Deny"
    actions = [
      "secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue",
      "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:GetParameterHistory",
      "kms:Decrypt", "kms:GenerateDataKey*", "ecr:GetAuthorizationToken", "codeartifact:GetAuthorizationToken",
      "ec2:GetPasswordData", "redshift:GetClusterCredentials*", "lambda:GetFunction", "sts:GetSessionToken",
    ]
    resources = ["*"]
  }
  dynamic "statement" {
    for_each = length(var.sensitive_buckets) > 0 ? [1] : []
    content {
      effect    = "Deny"
      actions   = ["s3:GetObject*"]
      resources = [for b in var.sensitive_buckets : "arn:aws:s3:::${b}/*"]
    }
  }
}

resource "aws_iam_role_policy" "read_deny_secrets" {
  for_each = local.read_roles
  name     = "deny-secret-reads"
  role     = aws_iam_role.read[each.key].name
  policy   = data.aws_iam_policy_document.deny_secrets.json
}

# ---------- write roles (non-production, only the listed operations) ----------

resource "aws_iam_role" "write" {
  for_each             = local.write_roles
  name                 = "ws-${each.key}-write"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
  tags                 = { project = each.value.project, environment = each.value.env, purpose = "secure-executor" }
}

resource "aws_iam_role_policy" "write" {
  for_each = local.listed_write_roles
  name     = "allowed-writes"
  role     = aws_iam_role.write[each.key].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.actions[each.key]
      Resource = "*"
      # Narrow further per project (resource ARNs or tags) before using it outside a test account.
      Condition = { StringEquals = { "aws:ResourceTag/project" = each.value.project } }
    }]
  })
}

# «*»: the managed policies you chose, minus what no agent write may do whatever the policy (same list as the executor's).
resource "aws_iam_role_policy_attachment" "write_any" {
  for_each   = local.write_attachments
  role       = aws_iam_role.write[each.value.role].name
  policy_arn = each.value.arn
}

data "aws_iam_policy_document" "deny_escalation" {
  source_policy_documents = [data.aws_iam_policy_document.deny_secrets.json]
  statement {
    effect = "Deny"
    actions = [
      "iam:PassRole", "iam:Create*", "iam:Attach*", "iam:Put*", "iam:Update*", "iam:Delete*", "iam:Add*", "iam:Remove*",
      "iam:SetDefaultPolicyVersion", "iam:Tag*", "iam:Untag*", "organizations:*", "account:*", "sso:*", "sso-directory:*",
      "identitystore:*", "ram:*", "sts:GetFederationToken",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "write_any_deny" {
  for_each = local.any_write_roles
  name     = "deny-escalation-and-secret-reads"
  role     = aws_iam_role.write[each.key].name
  policy   = data.aws_iam_policy_document.deny_escalation.json
}

# ---------- deploy roles (Terraform applies, non-production) ----------

resource "aws_iam_role" "deploy" {
  for_each             = local.deploy_roles
  name                 = "ws-${each.key}-deploy"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
  tags                 = { project = each.value.project, environment = each.value.env, purpose = "secure-executor" }
}

resource "aws_iam_role_policy_attachment" "deploy" {
  for_each   = local.deploy_attachments
  role       = aws_iam_role.deploy[each.value.role].name
  policy_arn = each.value.arn
}

# The state holds secrets in plain text: plans (read role) may read it, applies (deploy role) read and write it, and
# the agent never reaches it (secure-exec blocks s3api get-object).
resource "aws_iam_role_policy" "read_state" {
  for_each = local.state_bucket == "" ? {} : local.read_roles
  name     = "terraform-state-read"
  role     = aws_iam_role.read[each.key].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:ListBucket"], Resource = "arn:aws:s3:::${local.state_bucket}" },
      { Effect = "Allow", Action = ["s3:GetObject"], Resource = "arn:aws:s3:::${local.state_bucket}/*" },
    ]
  })
}

resource "aws_iam_role_policy" "deploy_state" {
  for_each = local.state_bucket == "" ? {} : local.deploy_roles
  name     = "terraform-state-write"
  role     = aws_iam_role.deploy[each.key].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:ListBucket"], Resource = "arn:aws:s3:::${local.state_bucket}" },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], Resource = "arn:aws:s3:::${local.state_bucket}/*" },
    ]
  })
}

resource "aws_s3_bucket" "state" {
  count  = var.create_state_bucket ? 1 : 0
  bucket = local.state_bucket
  tags   = { purpose = "secure-executor terraform state" }
}

resource "aws_s3_bucket_versioning" "state" {
  count  = var.create_state_bucket ? 1 : 0
  bucket = aws_s3_bucket.state[0].id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_public_access_block" "state" {
  count                   = var.create_state_bucket ? 1 : 0
  bucket                  = aws_s3_bucket.state[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  count  = var.create_state_bucket ? 1 : 0
  bucket = aws_s3_bucket.state[0].id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

output "state_bucket" { value = local.state_bucket }

output "account_id" { value = data.aws_caller_identity.me.account_id }
output "access_key_id" { value = try(aws_iam_access_key.executor[0].id, null) }
output "secret_access_key" {
  value     = try(aws_iam_access_key.executor[0].secret, null)
  sensitive = true
}
output "read_role_arns" { value = { for k, r in aws_iam_role.read : k => r.arn } }
output "write_role_arns" { value = { for k, r in aws_iam_role.write : k => r.arn } }
output "deploy_role_arns" { value = { for k, r in aws_iam_role.deploy : k => r.arn } }
