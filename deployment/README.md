# GKE learning environment

Terraform manages infrastructure. The separate [investigator package](#investigator-identity-on-gke) manages Kubernetes identity and read access. The three roots target `agent-k8s-management-516108` in London. Each pins HashiCorp Google 7.46.2. Use Terraform 1.12 or newer in the 1.x series, Python 3.11+, Bash, jq, gcloud, the GKE auth plugin and kubectl. The local checks used Terraform 1.17.2 on Linux amd64.

| Root | Empty-state plan | Lifetime and state |
| --- | ---: | --- |
| `state-bootstrap` | 3 | Storage API, versioned bucket and one operator grant. Keep the local state and backup on encrypted storage outside Git. |
| `foundation` | 19 | Ten API registrations, Docker registry, two service accounts, two custom roles and four additive IAM memberships. GCS prefix `ai-proj-k8s-dev/foundation`. |
| `cluster` | 5 | Custom VPC, subnet, Standard zonal cluster, separate worker pool and one workload trust grant. GCS prefix `ai-proj-k8s-dev/cluster`. |

Counts are Terraform managed addresses, including already enabled APIs. GKE also owns supporting VMs, disks, firewall rules, routes and service agents. The cluster reads two service accounts by name. It does not read the foundation state. The GCS prefixes separate lifecycle and locking, but the operator can read both. No Git AI Agent state, registry, plan bucket, identity or GitHub federation is used.

## Dev naming and state

Every root validates `environment = "dev"`. [Backend blocks](https://developer.hashicorp.com/terraform/language/backend) cannot interpolate variables. Both GCS roots pin literal bucket and prefix values checked by the offline validator. Before adding another environment, separately review its bucket, prefixes, bootstrap path, IAM, address plan and variable validation together. Use the default workspace only. Never override these GCS backends, migrate an existing state or reuse a saved plan across environments.

| Resource | Dev name |
| --- | --- |
| State bucket | `ai-proj-k8s-dev-tfstate-334624550260` |
| VPC and subnet | `ai-proj-k8s-dev-vpc`, `ai-proj-k8s-dev-subnet` |
| Secondary ranges | `ai-proj-k8s-dev-pods`, `ai-proj-k8s-dev-services` |
| Cluster and node pool | `ai-proj-k8s-dev-gke`, `ai-proj-k8s-dev-workers` |
| Artifact Registry | `ai-proj-k8s-dev-registry` |
| Node and runtime account IDs | `ai-proj-k8s-dev-nodes`, `ai-proj-k8s-dev-runtime` |
| Custom role IDs | `aiProjK8sDevPredict`, `aiProjK8sDevMemory` |
| Namespace and ServiceAccount | `ai-proj-k8s-dev`, `ai-proj-k8s-dev-investigator` |

The state bucket and registry carry `lifecycle=persistent`. The cluster and both node configurations carry `lifecycle=ephemeral`. All use `project=ai-proj`, `workload=k8s-ai-agent`, `environment=dev` and `managed_by=terraform`. These are Google resource labels. The pinned provider exposes no corresponding labels on these VPC, subnet, IAM or API registration resources.

## Isolation and access

- Nodes use `10.90.0.0/24`, Pods `10.90.16.0/20`, Services `10.90.1.0/24` and the control plane `10.90.32.0/28`. Confirm ranges against current routes, peerings, VPNs and future connectivity before approval. The network is custom mode, separate from the default VPC.
- Both the transient default pool and steady worker use the dedicated node account, COS, GKE metadata server and a 30 GB balanced persistent boot disk. GKE removes its initial pool. One e2-standard-2 worker remains, with automatic repair and upgrades in REGULAR. Zero surge and one unavailable allow downtime. No high availability or autoscaling is implied.
- Both IP endpoints are disabled. The [DNS endpoint](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/latest/network-isolation) accepts external operator traffic through Google APIs with IAM. Kubernetes bearer tokens and client certificates over DNS are disabled. This is externally reachable management access. Grant only approved operators cluster discovery and connection permissions (`container.clusters.get`, `container.clusters.connect`) and separately authorize any Kubernetes reads. The application has no operator role.
- [Private Google Access](https://docs.cloud.google.com/vpc/docs/configure-private-google-access) uses default DNS and the Google default gateway route for Google APIs, including Vertex AI, Memory Bank, IAM credentials, logging and Artifact Registry. Keep DNS resolution and HTTPS egress to supported Google endpoints available. Private nodes have no external IP. There is no provisioned NAT, bastion, load balancer or ingress. HTTP load balancing is disabled. This does not prevent a future privileged operator from creating a LoadBalancer Service.
- Build and publish complete images outside the private network. Public registries, PyPI and arbitrary internet services are not reachable through Private Google Access. Reassess mirrors or priced NAT only for a concrete external dependency. Verify organization egress policy, DNS and any VPC Service Controls perimeter before deployment.

### Identity boundaries

The [node account](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/service-accounts) has the default node system role and [repository-scoped image reads](https://docs.cloud.google.com/artifact-registry/docs/integrate-gke). The cloud-platform OAuth scope leaves authorization to IAM. The operator creating the pool needs `iam.serviceAccounts.actAs` on this account. No runtime image writer, service account keys or authoritative policy bindings are created.

The runtime account has [prediction](https://docs.cloud.google.com/gemini/platform/models/access-control) and three [Memory Bank permissions](https://docs.cloud.google.com/gemini/platform/scale/memory-bank/setup) for direct create, get (completion polling and readback) and retrieve. No list, generation, deletion or session grants. The [memory condition](https://docs.cloud.google.com/gemini/platform/scale/memory-bank/iam-conditions) requires the ADK app scope and a user scope. It is project-wide across matching scopes, not bank-specific or a substitute for user authentication. Verify conditional access for long-running operations with the actual runtime principal before enabling memory. Stop on denied access and investigate the permission check. Do not broaden to Vertex AI User. Review inherited grants separately.

The temporary root authorizes the `ai-proj-k8s-dev-investigator` Kubernetes service account in namespace `ai-proj-k8s-dev` to impersonate the runtime account via [GKE Workload Identity Federation](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/workload-identity). The Kubernetes package annotates that account with `iam.gke.io/gcp-service-account` and the runtime email. The pool is shared across GKE clusters in this project. Restrict who can create matching namespaces, service accounts and Pods on any such cluster. Terraform creates no Kubernetes object or GitHub trust.

[GKE identity sameness](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/workload-identity) means the named subject alone cannot prove the originating cluster. A cluster principal set alone covers every workload there. Separate grants would allow either principal. [Principal subject conditions](https://docs.cloud.google.com/iam/docs/conditions-attribute-reference) are documented for principal access boundary bindings. Do not assume they can narrow this service account allow policy. Before granting access, require a trusted single-cluster pool or enforce namespace and account exclusivity across every cluster. For stronger isolation evaluate binding the unique Kubernetes ServiceAccount UID after creation in a separate phase, including revocation on recreation, or isolate the project.

The installed ADK passes `app_name` and `user_id` to direct create and similarity retrieval. The SDK can poll the operation and read back the result. The documented scope attribute does not identify a bank. No [documented resource name condition](https://docs.cloud.google.com/iam/docs/conditions-resource-attributes) was established for all these operations. Keep the existing numeric bank ID in trusted runtime configuration. Before production, verify denied cross-scope access, authenticated user isolation and operation polling. If bank-exclusive IAM is required, require a separately verified resource boundary or dedicated project before enabling access.

The future Deployment must set its Pod template's `serviceAccountName` to `ai-proj-k8s-dev-investigator`. Its annotated ServiceAccount links to the Google runtime account for ADC. Each reviewed target namespace needs a read-only Role and a RoleBinding naming that ServiceAccount and its source namespace. Use [KIND RBAC](../infra/kubernetes/investigator-rbac.yaml) as a verb reference and keep token automount disabled pending a reviewed credential design.

## Operator runbook

Run from the repository root in a trusted shell. The local check uses a fresh Terraform data directory for each root, backend-disabled initialization, locked providers and mock plans. It checks resource inventories without using ADC. Provider downloads may require network access.

```bash
.venv/bin/python deployment/validate.py
```

The remaining steps are for a separately authorized live change. Use keyless operator ADC and confirm the intended gcloud account and quota project. Require billing and Service Usage, permission to enable the listed services, manage the dedicated resources and add the stated IAM grants. Check available quota, organization policy, the existing GKE service agents and globally unique bucket name. Stop on a name collision, unknown existing state, or an unexpected project. Do not adopt existing resources. Review each saved plan locally before the separate apply command. Plans and state can contain credentials.

### 1. Bootstrap once

Use a persistent protected directory. Keep the same path on subsequent runs. Back it up securely after changes. Replace the example email. Use a clean shell without backend overrides or extra Terraform CLI arguments.

```bash
set -euo pipefail
umask 077
project=agent-k8s-management-516108
region=europe-west2
zone=europe-west2-a
export TF_VAR_environment=dev TF_WORKSPACE=default
prefix="ai-proj-k8s-$TF_VAR_environment"
cluster="$prefix-gke"
registry="$prefix-registry"
bucket="$prefix-tfstate-334624550260"
private="$HOME/.local/state/$prefix"
mkdir -p "$private"
chmod 700 "$private"
plans=$(mktemp -d "$private/run.XXXXXXXX")
export TF_VAR_state_operator='user:operator@example.invalid'
gcloud auth list --filter=status:ACTIVE
test "$(gcloud projects describe "$project" --format='value(projectNumber)')" = 334624550260
gcloud compute networks subnets list --project="$project"
terraform -chdir=deployment/state-bootstrap init -lockfile=readonly -backend-config="path=$private/bootstrap.tfstate"
terraform -chdir=deployment/state-bootstrap plan -out="$plans/bootstrap.tfplan"
terraform -chdir=deployment/state-bootstrap show "$plans/bootstrap.tfplan"
```

After approving the bucket, recoverability and exact operator member, run:

```bash
terraform -chdir=deployment/state-bootstrap apply "$plans/bootstrap.tfplan"
test "$(terraform -chdir=deployment/state-bootstrap output -raw bucket)" = "$bucket"
gcloud storage buckets describe "gs://$bucket" --project="$project"
```

Require uniform access, public access prevention, versioning and seven-day soft delete. [GCS state locking](https://developer.hashicorp.com/terraform/language/backend/gcs) uses lock objects, so avoid bucket retention policies that prevent lock deletion. If recovery is necessary, stop concurrent runs, preserve the current state, inspect object generations and restore the reviewed generation under an approved recovery procedure. Validate lineage, serial and a fresh plan. Never force-unlock a live run. Version history accrues storage costs.

### 2. Persistent foundation

```bash
terraform -chdir=deployment/foundation init -lockfile=readonly
terraform -chdir=deployment/foundation plan -lock-timeout=2m -out="$plans/foundation.tfplan"
terraform -chdir=deployment/foundation show "$plans/foundation.tfplan"
```

Require the dedicated names and additive memberships only. No disabled services or unexpected replacements. After approval:

```bash
terraform -chdir=deployment/foundation apply "$plans/foundation.tfplan"
terraform -chdir=deployment/foundation output
gcloud artifacts repositories describe "$registry" --location="$region" --project="$project"
```

Allow API enablement and IAM propagation to finish. Bucket, registry, custom roles and service accounts use Terraform lifecycle and provider deletion guards. API registrations explicitly retain services. Never destroy either persistent root as part of cluster cleanup.

### 3. Create and verify a learning cluster

For subsequent labs reuse the shell settings and create a fresh private plans directory. Do not replay old plans. Check that only the five temporary addresses are added on initial creation.

```bash
terraform -chdir=deployment/cluster init -lockfile=readonly
terraform -chdir=deployment/cluster plan -lock-timeout=2m -out="$plans/cluster.tfplan"
terraform -chdir=deployment/cluster show "$plans/cluster.tfplan"
```

After approval:

```bash
terraform -chdir=deployment/cluster apply "$plans/cluster.tfplan"
gcloud container clusters describe "$cluster" --zone="$zone" --project="$project" \
  --format='yaml(location,network,subnetwork,privateClusterConfig.enablePrivateNodes,controlPlaneEndpointsConfig,workloadIdentityConfig,releaseChannel,nodePools.name)'
gcloud container node-pools describe "$prefix-workers" --cluster="$cluster" --zone="$zone" --project="$project" \
  --format='yaml(config.machineType,config.diskSizeGb,config.diskType,config.serviceAccount,config.workloadMetadataConfig,management,networkConfig)'
export KUBECONFIG="$plans/operator.kubeconfig"
gcloud container clusters get-credentials "$cluster" --dns-endpoint --zone="$zone" --project="$project"
kubectl get nodes -o wide
kubectl get nodes -o json | jq -e '(.items | length) == 1 and all(.items[].status.addresses[]; .type != "ExternalIP")'
terraform -chdir=deployment/cluster plan -lock-timeout=2m -detailed-exitcode
```

Require one Ready private worker, the intended account and pool, disabled IP access, IAM DNS access and a no-change plan. The separate operator kubeconfig leaves KIND untouched. Exit code 2 means drift and requires investigation before proceeding.

### 4. Tear down the cluster only

Use the same protected environment. Confirm that no workload, volume or external service needs preservation. The following guard rejects changes outside the exact five temporary addresses and verifies dev resource names, project, location and workload trust. Stop on any error or a false result.

```bash
terraform -chdir=deployment/cluster state list
terraform -chdir=deployment/cluster plan -destroy -lock-timeout=2m -out="$plans/remove.tfplan"
terraform -chdir=deployment/cluster show "$plans/remove.tfplan"
terraform -chdir=deployment/cluster show -json "$plans/remove.tfplan" | jq -e -f deployment/cluster/destroy.jq
```

After reviewing and explicitly approving this destroy plan:

```bash
terraform -chdir=deployment/cluster apply "$plans/remove.tfplan"
remaining=$(terraform -chdir=deployment/cluster state list)
test -z "$remaining"
gcloud container clusters list --project="$project" --filter="name=$cluster"
gcloud compute networks list --project="$project" --filter="name=$prefix-vpc"
gcloud artifacts repositories describe "$registry" --location="$region" --project="$project"
gcloud storage buckets describe "gs://$bucket" --project="$project" --format='value(name)'
unset KUBECONFIG
```

Confirm cluster and network listings are empty. Check for residual disks, IPs and load balancers in billing and Compute Engine. Retain the bootstrap state and protected backups. Securely dispose of saved plans and the temporary operator kubeconfig. No Memory Bank data or Git AI Agent resources belong to this destroy plan.

## Investigator identity on GKE

The [dev overlay](kubernetes/overlays/dev/) owns four objects outside Terraform. The application namespace and ServiceAccount are separate from the diagnostic Role and RoleBinding in `default`. The binding explicitly names the application namespace. No Namespace object for `default` is managed. The collector reads Pods, logs, events, Deployment owners and ReplicaSet history. Deployment list is retained for parity with the KIND permission contract. These grants cover all matching resources in `default`, including potentially sensitive logs.

Restrict who can create or change Pods and workload controllers in `ai-proj-k8s-dev`, mint ServiceAccount tokens, impersonate identities or edit bindings. A Pod using this identity can acquire its Google privileges even with Kubernetes token automount disabled. Review existing grants and namespace ownership before proceeding. Never take over unrelated objects or force field conflicts.

### Base and environment overlays

- [base/](kubernetes/base/) defines the generic investigator ServiceAccount with token automount disabled, common application labels and the shared eight read permissions. Render this layer for inspection only. It lacks a deployment namespace, Google identity and authorization binding.
- [overlays/dev/](kubernetes/overlays/dev/) includes the base through `resources`, alongside its Namespace and RoleBinding. Its labels cover all four objects, including the two created only here. No label selectors are changed.
- [overlays/dev/patches/](kubernetes/overlays/dev/patches/) contains targeted JSON patches. `service-account-patch.yaml` sets the account name, application namespace and Google runtime annotation. `role-name-namespace.yaml` names the Role and places it in `default`. The binding explicitly references the final Role and cross-namespace subject. Avoid global namespace and name transformations that could relocate the access grant or invalidate these references.

Deploy only reviewed environment overlays. Each environment needs its own approved Google runtime identity and Terraform trust matching its exact Kubernetes principal. The directory and namespace conventions are `dev` → `ai-proj-k8s-dev`, `staging` → `ai-proj-k8s-stg` and `production` → `ai-proj-k8s-prod`. Only dev is active. Staging and production contain only `patches/.gitkeep`. Never recursively render every environment. Activate each separately after reviewing infrastructure, state isolation, IAM, diagnostic targets and cluster access. Add its own Kustomization, resources, named patches and tests. Terraform still accepts dev only.

When a workload is approved, use the overlay's `images` field to match the base image by `name` and pin its immutable `digest` (`sha256:…`). Promote the same verified digest through reviewed overlay changes. There is no workload or image reference in this package today.

### Render locally

From the repository root, inspect the two shared objects and then the four final dev objects. The offline tests use the existing Python environment and kubectl with Kustomize (validated with v1.36.1 and v5.8.1).

```bash
KUBECONFIG=/dev/null kubectl kustomize deployment/kubernetes/base
KUBECONFIG=/dev/null kubectl kustomize deployment/kubernetes/overlays/dev
```

For operator admission, use Bash to capture only the dev overlay in a protected directory. Review the complete render and split that same snapshot for namespace-first admission.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
.venv/bin/python -m pytest -q tests/deployment
KUBECONFIG=/dev/null kubectl kustomize deployment/kubernetes/overlays/dev > "$work/all.yaml"
cat "$work/all.yaml"
.venv/bin/python - "$work" <<'PY'
from pathlib import Path
import sys
import yaml
root = Path(sys.argv[1])
docs = list(yaml.safe_load_all((root / "all.yaml").read_text()))
assert sorted(d["kind"] for d in docs) == ["Namespace", "Role", "RoleBinding", "ServiceAccount"]
for d in docs:
    (root / (d["kind"] + ".yaml")).write_text(yaml.safe_dump(d))
PY
```

### Operator-only admission and apply

Use the same shell after approval. Obtain fresh DNS credentials in an isolated file. Stop on any unexpected project, location, context or cluster. Check for existing names before first installation and inspect any pre-existing objects for ownership and additional grants.

```bash
project=agent-k8s-management-516108
zone=europe-west2-a
cluster=ai-proj-k8s-dev-gke
ns=ai-proj-k8s-dev
sa="$ns-investigator"
runtime="$ns-runtime@$project.iam.gserviceaccount.com"
ctx="gke_${project}_${zone}_${cluster}"
export KUBECONFIG="$work/operator.kubeconfig"
gcloud container clusters get-credentials "$cluster" --project="$project" --zone="$zone" --dns-endpoint
test "$(kubectl config current-context)" = "$ctx"
operator_kubectl() { kubectl --context="$ctx" "$@"; }
operator_kubectl get namespace "$ns" --ignore-not-found
operator_kubectl get role "$ns-diagnostics-reader" -n default --ignore-not-found
operator_kubectl get rolebinding "$ns-investigator-read" -n default --ignore-not-found
access=(-f "$work/ServiceAccount.yaml" -f "$work/Role.yaml" -f "$work/RoleBinding.yaml")
apply_args=(--server-side --field-manager=ai-proj-k8s-dev-identity)
operator_kubectl apply "${apply_args[@]}" --dry-run=server -f "$work/Namespace.yaml" -o yaml
```

Review admission output before each real apply. A dry-run namespace does not exist for subsequent requests. Approve and create it first, then inspect the remaining server-side dry run.

```bash
operator_kubectl apply "${apply_args[@]}" -f "$work/Namespace.yaml"
operator_kubectl wait --for=jsonpath='{.status.phase}'=Active namespace/"$ns" --timeout=60s
operator_kubectl get serviceaccount "$sa" -n "$ns" --ignore-not-found
operator_kubectl apply "${apply_args[@]}" --dry-run=server "${access[@]}" -o yaml
```

After approval, apply and verify the account, Role and binding.

```bash
operator_kubectl apply "${apply_args[@]}" "${access[@]}"
operator_kubectl get serviceaccount "$sa" -n "$ns" -o json |
  jq -e --arg runtime "$runtime" '.automountServiceAccountToken == false and .metadata.annotations["iam.gke.io/gcp-service-account"] == $runtime'
operator_kubectl get role "$ns-diagnostics-reader" -n default -o yaml
operator_kubectl get rolebinding "$ns-investigator-read" -n default -o yaml
```

### Effective access checks

An authorized operator needs impersonation rights for the ServiceAccount and [its groups](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#service-account-tokens). Never grant these rights to the investigator. Run [can-i](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_auth/kubectl_auth_can-i/) for each expected answer. Stop on an error, unexpected allow or missing read. Inspect other bindings, group grants and GKE IAM before running any workload. A failed impersonation request is inconclusive.

```bash
as_investigator=(--as="system:serviceaccount:$ns:$sa" --as-group=system:authenticated
  --as-group=system:serviceaccounts --as-group="system:serviceaccounts:$ns")
check_access() {
  local expected=$1 answer status=0
  shift
  answer=$(operator_kubectl auth can-i "${as_investigator[@]}" "$@") || status=$?
  printf '%s -> %s (expected %s)\n' "$*" "$answer" "$expected"
  [[ "$expected:$answer:$status" == yes:yes:0 || "$expected:$answer:$status" == no:no:1 ]]
}
for resource in pods deployments.apps replicasets.apps; do
  for verb in get list; do check_access yes "$verb" "$resource" -n default; done
  for verb in create update patch delete deletecollection watch; do
    check_access no "$verb" "$resource" -n default
  done
done
check_access yes get pods --subresource=log -n default
check_access yes list events -n default
for resource in secrets configmaps; do
  for verb in get list watch; do check_access no "$verb" "$resource" -n default; done
done
for sub in exec attach proxy portforward; do
  for verb in get create; do check_access no "$verb" pods --subresource="$sub" -n default; done
done
check_access no create roles.rbac.authorization.k8s.io -n default
check_access no create rolebindings.rbac.authorization.k8s.io -n default
check_access no list nodes
check_access no list pods --all-namespaces
for target in kube-system "$ns"; do check_access no list pods -n "$target"; done
```

### Future credentials and cleanup

Before live diagnostics, test ADC through the GKE metadata server in a separately approved workload. Confirm the runtime principal in audit evidence and verify allowed and denied operations without printing tokens. Neither the annotation nor impersonation proves Google authentication. For Kubernetes API reads, keep automount off and explicitly project a short-lived, rotating [API audience token](https://kubernetes.io/docs/concepts/security/service-accounts/) alongside the namespace root CA bundle. Verify TLS and the expected ServiceAccount identity, reload rotated credentials and fail closed. Do not mount an operator kubeconfig, create a token Secret or grant ConfigMap reads.

For approved removal on a retained cluster, first stop all consumers, recheck the context and confirm ownership. Remove the binding first. Leave the application namespace in place unless separately reviewed as empty and disposable. Never delete the whole Kustomization as a shortcut.

```bash
test "$(kubectl config current-context)" = "$ctx"
operator_kubectl delete -f "$work/RoleBinding.yaml"
operator_kubectl delete -f "$work/Role.yaml"
operator_kubectl delete -f "$work/ServiceAccount.yaml"
unset KUBECONFIG
```

Securely dispose of the temporary operator directory after use. Terraform cluster teardown already removes Kubernetes objects with the cluster. Keep both persistent Terraform roots and the existing Memory Bank intact. On recreation, confirm the Terraform workload trust, obtain fresh credentials and repeat rendering, admission and verification even when the context name is unchanged.

## Deployment prerequisites

- The local KIND collector accepts only `kind-k8s-ai-agent-vs`, a loopback API endpoint, a private short-lived token-only kubeconfig and the verified `default/k8s-investigator` identity. Keep those controls. The existing Dockerfile uses Python slim without kubectl. For GKE review the [in-cluster backend and required volume](../docs/in_cluster_diagnostics.md) before adding any Pod template. Do not mount this operator kubeconfig or reuse the KIND preparation script.
- Future manifests must restrict reads to approved namespaces. Preserve get/list for Pods, ReplicaSets and Deployments, get for Pod logs, and list for events. Use a namespaced RoleBinding to the intended workload principal. Never grant Secrets, exec, writes or cluster-admin. GKE metadata credentials authorize Google APIs independently of Kubernetes RBAC. Review projected Kubernetes credentials separately.
- The current container starts Uvicorn on 8080 and copies source but no historical evidence. Locate the evidence root relative to the installed package and supply reviewed, read-only evidence there (normally `/code/evidence` with the current editable layout). Verify a frozen offline startup and the installed STDIO worker. The existing HTTP transport requires authenticated loopback. Do not expose or redirect it to a Service. Application manifests, private HTTP networking, production authentication, image publication and deployment automation remain separate reviews.
- Preserve the global model configuration and ADC. Verify metadata access, service account annotation, scoped authorizations and application identity before serving traffic. The stock ASGI server does not authenticate memory users. Session and artifact settings stay independent. No SQLite persistence or shared storage is implied by the node disk.

### Retained Memory Bank

The [pinned provider](https://registry.terraform.io/providers/hashicorp/google/7.46.2/docs/resources/vertex_ai_reasoning_engine) exposes a Reasoning Engine resource and import by resource name. Its installed schema lacks standalone Memory Bank and context configuration. Do not import the existing bank as a generic engine. The [current resource documentation](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/vertex_ai_reasoning_engine) may describe additional fields in other versions. Reassess schema coverage, immutable fields, IAM and no-change import planning in a separately approved adoption phase.

Leave memory off initially. Later use the existing [managed runtime configuration](../README.md#optional-investigation-memory) with this project, `europe-west2`, and the verified numeric ID for `ai-proj-k8s-memory-bank`. Confirm a unique exact match before enabling it. No Terraform root reads, imports or owns this resource.

## Cost envelope

Indicative on-demand list prices checked 17 December 2026. Assume 730 hours per month and £0.78 per USD for planning only. Recheck local SKUs, taxes, credit eligibility and actual exchange rates before use.

| Item | Estimate and basis |
| --- | --- |
| [GKE Standard management](https://cloud.google.com/kubernetes-engine/pricing) | $0.10/hour or $73/month. Eligible zonal usage can draw on the billing account's shared $74.40 monthly allowance. |
| [Compute](https://cloud.google.com/products/compute/pricing) | One Linux e2-standard-2 at [London on-demand rates](https://costfluent.com/tools/instances/gcp/e2-standard-2), about $0.08634/hour or $63.03/month. |
| [Balanced disk](https://cloud.google.com/compute/disks-image-pricing) | 30 GB at [London rates](https://gcloud-compute.com/pd-balanced.html) of about $0.12/GB-month, $3.60/month, prorated. |
| [Networking](https://cloud.google.com/vpc/network-pricing) | No external worker IPv4, NAT, LB or bastion provisioned. Budget zero fixed network appliances. Transfer across regions, zones or internet boundaries can be billed. |
| [Artifact Registry](https://cloud.google.com/artifact-registry/pricing) and [state](https://cloud.google.com/storage/pricing) | Registry storage about $0.10/GiB-month above the shared free 0.5 GiB. Allow a few cents per GiB-month for regional state, plus operations, retained versions and soft deletes. Check scanning, logging and monitoring usage separately. |
| [Gemini](https://cloud.google.com/gemini-enterprise-agent-platform/generative-ai/pricing) | Global 3.8 Flash introductory input/output per million tokens $0.75/$3.75 through December 2026, then advertised $1.50/$7.50. No inference from infrastructure alone. |
| [Memory Bank](https://cloud.google.com/products/gemini-enterprise-agent-platform/pricing) | $0.30/GiB-month including revisions, $0.085 per 3 million reads or 1 million writes, plus applicable embedding and generation tokens. Retention charges can continue while GKE is absent. |

Steady worker and disk cost about £52/month if the entire management fee is covered, or £109/month without that allowance. Eight hours is roughly £0.57 or £1.19 respectively, before ancillary charges. Allow for transient nodes during creation, repair and replacement. Treat the reported £225.15 credit as shared and finite. Set and monitor the proposed £20 monthly alert separately. Alerts can lag and do not stop usage. Tear down after each lab.
