locals {
  investigator = "${local.prefix}-investigator"
  zone         = "${local.region}-a"
}

# Look up the two identities without giving this root access to foundation state.
data "google_service_account" "nodes" {
  account_id = "${local.prefix}-nodes"
}

data "google_service_account" "runtime" {
  account_id = "${local.prefix}-runtime"
}

resource "google_container_cluster" "agent" {
  name                     = "${local.prefix}-gke"
  resource_labels          = local.labels
  location                 = local.zone
  network                  = google_compute_network.agent.id
  subnetwork               = google_compute_subnetwork.agent.id
  networking_mode          = "VPC_NATIVE"
  deletion_protection      = false
  remove_default_node_pool = true
  initial_node_count       = 1
  enable_shielded_nodes    = true
  enable_legacy_abac       = false

  release_channel {
    channel = "REGULAR"
  }

  ip_allocation_policy {
    cluster_secondary_range_name  = "${local.prefix}-pods"
    services_secondary_range_name = "${local.prefix}-services"
  }

  private_cluster_config {
    enable_private_nodes   = true
    master_ipv4_cidr_block = "10.90.32.0/28"
  }

  control_plane_endpoints_config {
    dns_endpoint_config {
      allow_external_traffic    = true
      enable_k8s_certs_via_dns  = false
      enable_k8s_tokens_via_dns = false
    }

    ip_endpoints_config {
      enabled = false
    }
  }

  workload_identity_config {
    workload_pool = "${local.project}.svc.id.goog"
  }

  addons_config {
    http_load_balancing {
      disabled = true
    }
  }

  service_external_ips_config {
    enabled = false
  }

  # GKE briefly creates a default pool. Never use the default Compute identity.
  node_config {
    resource_labels = local.labels
    service_account = data.google_service_account.nodes.email
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]
    machine_type    = "e2-standard-2"
    image_type      = "COS_CONTAINERD"
    boot_disk {
      size_gb   = 30
      disk_type = "pd-balanced"
    }
    workload_metadata_config {
      mode = "GKE_METADATA"
    }
  }
}

resource "google_container_node_pool" "worker" {
  name       = "${local.prefix}-workers"
  cluster    = google_container_cluster.agent.name
  location   = local.zone
  node_count = 1

  management {
    auto_repair  = true
    auto_upgrade = true
  }

  # A single-node learning cluster accepts downtime instead of paying for surge.
  upgrade_settings {
    max_surge       = 0
    max_unavailable = 1
  }

  network_config {
    enable_private_nodes = true
  }

  node_config {
    resource_labels = local.labels
    service_account = data.google_service_account.nodes.email
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]
    machine_type    = "e2-standard-2"
    image_type      = "COS_CONTAINERD"
    boot_disk {
      size_gb   = 30
      disk_type = "pd-balanced"
    }
    workload_metadata_config {
      mode = "GKE_METADATA"
    }
    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }
  }
}

# Remove this application-specific trust grant before deleting the cluster.
resource "google_service_account_iam_member" "workload" {
  service_account_id = data.google_service_account.runtime.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${local.project}.svc.id.goog[${local.prefix}/${local.investigator}]"
  depends_on         = [google_container_cluster.agent]
}

output "cluster" {
  value = {
    name            = google_container_cluster.agent.name
    pool            = google_container_node_pool.worker.name
    namespace       = local.prefix
    service_account = local.investigator
  }
}
