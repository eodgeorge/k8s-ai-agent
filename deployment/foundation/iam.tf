resource "google_project_iam_member" "node_system" {
  project = local.project
  role    = "roles/container.defaultNodeServiceAccount"
  member  = google_service_account.identity["nodes"].member
}

resource "google_artifact_registry_repository_iam_member" "pull" {
  location   = local.region
  repository = google_artifact_registry_repository.images.repository_id
  role       = "roles/artifactregistry.reader"
  member     = google_service_account.identity["nodes"].member
}

resource "google_project_iam_custom_role" "predict" {
  role_id         = "aiProjK8s${title(var.environment)}Predict"
  title           = "${local.prefix} inference"
  permissions     = ["aiplatform.endpoints.predict"]
  deletion_policy = "PREVENT"

  lifecycle {
    prevent_destroy = true
  }

  depends_on = [google_project_service.api]
}

resource "google_project_iam_member" "predict" {
  project = local.project
  role    = google_project_iam_custom_role.predict.name
  member  = google_service_account.identity["runtime"].member
}

# Direct creation, completion polling and similarity retrieval only.
resource "google_project_iam_custom_role" "memory" {
  role_id = "aiProjK8s${title(var.environment)}Memory"
  title   = "${local.prefix} investigation memory"
  permissions = [
    "aiplatform.memories.create",
    "aiplatform.memories.get",
    "aiplatform.memories.retrieve",
  ]
  deletion_policy = "PREVENT"

  lifecycle {
    prevent_destroy = true
  }

  depends_on = [google_project_service.api]
}

resource "google_project_iam_member" "memory" {
  project = local.project
  role    = google_project_iam_custom_role.memory.name
  member  = google_service_account.identity["runtime"].member

  condition {
    title      = "Investigator app and user scopes"
    expression = "api.getAttribute('aiplatform.googleapis.com/memoryScope', {})['app_name'] == 'k8s_investigator' && 'user_id' in api.getAttribute('aiplatform.googleapis.com/memoryScope', {})"
  }
}
