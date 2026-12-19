# Inspect a saved destroy plan locally. Never print its sensitive contents.
"agent-k8s-management-516108" as $project |
"ai-proj-k8s-dev" as $prefix |
{
  "google_compute_network.agent": "vpc",
  "google_compute_subnetwork.agent": "subnet",
  "google_container_cluster.agent": "gke",
  "google_container_node_pool.worker": "workers"
} as $names |
"google_service_account_iam_member.workload" as $binding |
[.resource_changes[] | select(.mode == "managed")] as $changes |
(.variables.environment.value == "dev") and
(([$changes[].address] | sort) == (($names | keys) + [$binding] | sort)) and
all($changes[];
  .change.actions == ["delete"] and
  (.address as $address | .change.before |
    if $address == $binding then
      .role == "roles/iam.workloadIdentityUser" and
      .service_account_id == "projects/\($project)/serviceAccounts/\($prefix)-runtime@\($project).iam.gserviceaccount.com" and
      .member == "serviceAccount:\($project).svc.id.goog[\($prefix)/\($prefix)-investigator]"
    else
      .project == $project and .name == "\($prefix)-\($names[$address])" and
      (if $address == "google_container_node_pool.worker" then
         .cluster == "\($prefix)-gke" and .location == "europe-west2-a"
       elif $address == "google_container_cluster.agent" then .location == "europe-west2-a"
       elif $address == "google_compute_subnetwork.agent" then .region == "europe-west2"
       else true end)
    end)
)
