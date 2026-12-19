mock_provider "google" {}

override_resource {
  target          = google_service_account.identity["nodes"]
  override_during = plan
  values          = { member = "serviceAccount:nodes@fixture-project.iam.gserviceaccount.com" }
}

override_resource {
  target          = google_service_account.identity["runtime"]
  override_during = plan
  values          = { member = "serviceAccount:runtime@fixture-project.iam.gserviceaccount.com" }
}

override_resource {
  target          = google_project_iam_custom_role.predict
  override_during = plan
  values          = { name = "projects/fixture-project/roles/predict" }
}

override_resource {
  target          = google_project_iam_custom_role.memory
  override_during = plan
  values          = { name = "projects/fixture-project/roles/memory" }
}

run "persistent_services" {
  command = plan
  assert {
    condition = (
      length(google_project_service.api) == 10 &&
      alltrue([for api in google_project_service.api : !api.disable_on_destroy && api.deletion_policy == "ABANDON"]) &&
      google_artifact_registry_repository.images.repository_id == "ai-proj-k8s-dev-registry" &&
      google_artifact_registry_repository.images.format == "DOCKER" &&
      google_artifact_registry_repository.images.docker_config[0].immutable_tags &&
      google_artifact_registry_repository.images.deletion_policy == "PREVENT" &&
      google_project_iam_custom_role.predict.role_id == "aiProjK8sDevPredict" &&
      google_project_iam_custom_role.memory.role_id == "aiProjK8sDevMemory" &&
      length(google_service_account.identity) == 2 &&
      alltrue([for key, sa in google_service_account.identity : sa.account_id == "ai-proj-k8s-dev-${key}" && sa.deletion_policy == "PREVENT"]) &&
      google_project_iam_custom_role.predict.deletion_policy == "PREVENT" &&
      google_project_iam_custom_role.memory.deletion_policy == "PREVENT"
    )
    error_message = "Keep APIs enabled and protect the two identities, roles and application images."
  }

  assert {
    condition = (
      google_project_iam_member.node_system.member == google_service_account.identity["nodes"].member &&
      google_artifact_registry_repository_iam_member.pull.member == google_service_account.identity["nodes"].member &&
      google_project_iam_member.predict.member == google_service_account.identity["runtime"].member &&
      google_project_iam_member.memory.member == google_service_account.identity["runtime"].member &&
      google_project_iam_member.predict.role == google_project_iam_custom_role.predict.name &&
      google_project_iam_member.memory.role == google_project_iam_custom_role.memory.name &&
      google_project_iam_member.node_system.role == "roles/container.defaultNodeServiceAccount" &&
      google_artifact_registry_repository_iam_member.pull.role == "roles/artifactregistry.reader" &&
      google_artifact_registry_repository_iam_member.pull.repository == google_artifact_registry_repository.images.repository_id &&
      toset(google_project_iam_custom_role.predict.permissions) == toset(["aiplatform.endpoints.predict"]) &&
      toset(google_project_iam_custom_role.memory.permissions) == toset([
        "aiplatform.memories.create", "aiplatform.memories.get", "aiplatform.memories.retrieve"
      ]) &&
      strcontains(google_project_iam_member.memory.condition[0].expression, "['app_name'] == 'k8s_investigator'") &&
      strcontains(google_project_iam_member.memory.condition[0].expression, "'user_id' in")
    )
    error_message = "Limit image access to the repository and runtime access to prediction and scoped direct memory."
  }
}

run "reject_other_environment" {
  command = plan
  variables {
    environment = "prod"
  }
  expect_failures = [var.environment]
}
