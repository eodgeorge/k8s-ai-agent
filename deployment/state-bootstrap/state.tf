# Keep this root's local state in a protected operator directory.
variable "state_operator" {
  type        = string
  description = "Human operator with access to state and lock objects in this bucket."
  validation {
    condition     = can(regex("^user:[^@[:space:]]+@[^@[:space:]]+$", var.state_operator))
    error_message = "Use one explicit user IAM member."
  }
}

resource "google_project_service" "storage" {
  service            = "storage.googleapis.com"
  disable_on_destroy = false
  deletion_policy    = "ABANDON"
}

resource "google_storage_bucket" "state" {
  name                        = "${local.prefix}-tfstate-334624550260"
  labels                      = local.labels
  location                    = local.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  deletion_policy             = "PREVENT"

  versioning {
    enabled = true
  }

  soft_delete_policy {
    retention_duration_seconds = 604800
  }

  lifecycle {
    prevent_destroy = true
  }

  depends_on = [google_project_service.storage]
}

resource "google_storage_bucket_iam_member" "operator" {
  bucket = google_storage_bucket.state.name
  role   = "roles/storage.objectAdmin"
  member = var.state_operator
}

output "bucket" {
  value = google_storage_bucket.state.name
}
