mock_provider "google" {}

override_data {
  target = data.google_service_account.nodes
  values = { email = "ai-proj-k8s-dev-nodes@fixture-project.iam.gserviceaccount.com" }
}

override_data {
  target = data.google_service_account.runtime
  values = { name = "projects/fixture-project/serviceAccounts/ai-proj-k8s-dev-runtime@fixture-project.iam.gserviceaccount.com" }
}

run "isolated_zonal_cluster" {
  command = plan

  assert {
    condition = (
      google_compute_network.agent.name == "ai-proj-k8s-dev-vpc" &&
      google_compute_subnetwork.agent.name == "ai-proj-k8s-dev-subnet" &&
      google_container_node_pool.worker.name == "ai-proj-k8s-dev-workers" &&
      data.google_service_account.nodes.account_id == "ai-proj-k8s-dev-nodes" &&
      data.google_service_account.runtime.account_id == "ai-proj-k8s-dev-runtime" &&
      !google_compute_network.agent.auto_create_subnetworks &&
      !google_compute_network.agent.delete_default_routes_on_create &&
      google_compute_subnetwork.agent.private_ip_google_access &&
      google_compute_subnetwork.agent.ip_cidr_range == "10.90.0.0/24" &&
      { for r in google_compute_subnetwork.agent.secondary_ip_range : r.range_name => r.ip_cidr_range } == {
        "ai-proj-k8s-dev-pods" = "10.90.16.0/20", "ai-proj-k8s-dev-services" = "10.90.1.0/24"
      } &&
      google_container_cluster.agent.networking_mode == "VPC_NATIVE" &&
      google_container_cluster.agent.ip_allocation_policy[0].cluster_secondary_range_name == "ai-proj-k8s-dev-pods" &&
      google_container_cluster.agent.ip_allocation_policy[0].services_secondary_range_name == "ai-proj-k8s-dev-services" &&
      google_container_cluster.agent.private_cluster_config[0].enable_private_nodes &&
      google_container_cluster.agent.private_cluster_config[0].master_ipv4_cidr_block == "10.90.32.0/28" &&
      google_container_node_pool.worker.network_config[0].enable_private_nodes
    )
    error_message = "Keep dedicated non-overlapping address ranges and private workers with Google API access."
  }

  assert {
    condition = (
      google_container_cluster.agent.control_plane_endpoints_config[0].dns_endpoint_config[0].allow_external_traffic &&
      !google_container_cluster.agent.control_plane_endpoints_config[0].dns_endpoint_config[0].enable_k8s_certs_via_dns &&
      !google_container_cluster.agent.control_plane_endpoints_config[0].dns_endpoint_config[0].enable_k8s_tokens_via_dns &&
      !google_container_cluster.agent.control_plane_endpoints_config[0].ip_endpoints_config[0].enabled &&
      google_container_cluster.agent.addons_config[0].http_load_balancing[0].disabled &&
      !google_container_cluster.agent.service_external_ips_config[0].enabled &&
      google_container_cluster.agent.workload_identity_config[0].workload_pool == "${local.project}.svc.id.goog" &&
      google_service_account_iam_member.workload.role == "roles/iam.workloadIdentityUser" &&
      google_service_account_iam_member.workload.service_account_id == data.google_service_account.runtime.name &&
      google_service_account_iam_member.workload.member == "serviceAccount:${local.project}.svc.id.goog[ai-proj-k8s-dev/ai-proj-k8s-dev-investigator]"
    )
    error_message = "Require IAM-authenticated DNS, a single workload principal and no application ingress."
  }

  assert {
    condition = (
      google_container_cluster.agent.location == "europe-west2-a" &&
      google_container_cluster.agent.name == "ai-proj-k8s-dev-gke" &&
      google_container_cluster.agent.release_channel[0].channel == "REGULAR" &&
      google_container_cluster.agent.remove_default_node_pool &&
      google_container_cluster.agent.initial_node_count == 1 &&
      !google_container_cluster.agent.deletion_protection &&
      google_container_node_pool.worker.location == google_container_cluster.agent.location &&
      google_container_node_pool.worker.node_count == 1 &&
      google_container_node_pool.worker.management[0].auto_repair &&
      google_container_node_pool.worker.management[0].auto_upgrade &&
      google_container_node_pool.worker.upgrade_settings[0].max_surge == 0 &&
      google_container_node_pool.worker.upgrade_settings[0].max_unavailable == 1 &&
      alltrue([for config in [google_container_cluster.agent.node_config[0], google_container_node_pool.worker.node_config[0]] :
        config.service_account == data.google_service_account.nodes.email &&
        config.workload_metadata_config[0].mode == "GKE_METADATA" &&
        config.machine_type == "e2-standard-2" &&
        config.boot_disk[0].size_gb == 30 && config.boot_disk[0].disk_type == "pd-balanced"
      ])
    )
    error_message = "Keep the bootstrap and permanent pool small, isolated and upgradeable."
  }
}

run "reject_other_environment" {
  command = plan
  variables {
    environment = "prod"
  }
  expect_failures = [var.environment]
}
