# Proveedores permitidos en los cambios de Terraform del agente (deben coincidir con internal/awstf.AllowedProviders).
terraform {
  required_providers {
    aws    = { source = "hashicorp/aws", version = ">= 5.0, < 7.0" }
    random = { source = "hashicorp/random", version = ">= 3.0, < 4.0" }
  }
}
