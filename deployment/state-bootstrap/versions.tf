terraform {
  backend "local" {}

  required_version = ">= 1.12.0, < 2.0.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "= 7.46.2"
    }
  }
}

variable "environment" {
  type     = string
  default  = "dev"
  nullable = false
  validation {
    condition     = var.environment == "dev"
    error_message = "Only dev has reviewed state and identity boundaries."
  }
}

locals {
  prefix = "ai-proj-k8s-${var.environment}"
  labels = {
    project     = "ai-proj"
    workload    = "k8s-ai-agent"
    environment = var.environment
    managed_by  = "terraform"
    lifecycle   = "persistent"
  }
  project = "agent-k8s-management-516108"
  region  = "europe-west2"
}

provider "google" {
  project = local.project
  region  = local.region
}
