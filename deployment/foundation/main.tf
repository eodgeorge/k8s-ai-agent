resource "google_project_service" "api" {
  for_each = toset([
    "aiplatform.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "compute.googleapis.com",
    "container.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "sts.googleapis.com",
  ])

  service            = each.key
  disable_on_destroy = false
  deletion_policy    = "ABANDON"
}

resource "google_artifact_registry_repository" "images" {
  location        = local.region
  repository_id   = "${local.prefix}-registry"
  labels          = local.labels
  format          = "DOCKER"
  deletion_policy = "PREVENT"

  docker_config {
    immutable_tags = true
  }

  lifecycle {
    prevent_destroy = true
  }

  depends_on = [google_project_service.api]
}

resource "google_service_account" "identity" {
  for_each = {
    nodes   = "GKE worker nodes"
    runtime = "Kubernetes AI Agent runtime"
  }

  account_id      = "${local.prefix}-${each.key}"
  display_name    = "${local.prefix} ${each.value}"
  deletion_policy = "PREVENT"

  lifecycle {
    prevent_destroy = true
  }

  depends_on = [google_project_service.api]
}

output "repository" {
  value = google_artifact_registry_repository.images.registry_uri
}

output "service_accounts" {
  value = { for key, account in google_service_account.identity : key => account.email }
}
