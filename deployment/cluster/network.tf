resource "google_compute_network" "agent" {
  name                    = "${local.prefix}-vpc"
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
  # Private Google Access uses Google's default gateway route.
  delete_default_routes_on_create = false
}

resource "google_compute_subnetwork" "agent" {
  name                     = "${local.prefix}-subnet"
  region                   = local.region
  network                  = google_compute_network.agent.id
  ip_cidr_range            = "10.90.0.0/24"
  private_ip_google_access = true

  secondary_ip_range {
    range_name    = "${local.prefix}-pods"
    ip_cidr_range = "10.90.16.0/20"
  }

  secondary_ip_range {
    range_name    = "${local.prefix}-services"
    ip_cidr_range = "10.90.1.0/24"
  }
}
