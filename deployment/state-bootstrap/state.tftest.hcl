mock_provider "google" {}

run "protected_state" {
  command = plan
  variables {
    state_operator = "user:operator@example.invalid"
  }

  assert {
    condition = (
      google_storage_bucket.state.name == "ai-proj-k8s-dev-tfstate-334624550260" &&
      google_storage_bucket.state.location == "europe-west2" &&
      google_storage_bucket.state.public_access_prevention == "enforced" &&
      google_storage_bucket.state.uniform_bucket_level_access &&
      google_storage_bucket.state.versioning[0].enabled &&
      google_storage_bucket.state.soft_delete_policy[0].retention_duration_seconds >= 604800 &&
      !google_storage_bucket.state.force_destroy &&
      google_storage_bucket.state.deletion_policy == "PREVENT" &&
      google_project_service.storage.deletion_policy == "ABANDON" &&
      !google_project_service.storage.disable_on_destroy &&
      google_storage_bucket_iam_member.operator.role == "roles/storage.objectAdmin" &&
      google_storage_bucket_iam_member.operator.member == var.state_operator
    )
    error_message = "Protect state, backups and lock objects for a specific operator."
  }
}

run "reject_public_access" {
  command = plan
  variables {
    state_operator = "allUsers"
  }
  expect_failures = [var.state_operator]
}

run "reject_other_environment" {
  command = plan
  variables {
    environment    = "prod"
    state_operator = "user:operator@example.invalid"
  }
  expect_failures = [var.environment]
}
