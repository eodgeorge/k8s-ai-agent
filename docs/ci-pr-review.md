# CI and advisory review

## Independent CI

[CI](../.github/workflows/ci.yml) runs on branch pushes and pull requests. All jobs use disposable Ubuntu runners, read-only contents access and checkout without persisted credentials. PR code runs here with no cloud identity.

- `validate` uses Python 3.12, uv 0.13.10 and the locked extras. It checks lock consistency, installed dependencies, lint, formatting, typing and spelling. The offline suite uses mocked Gemini and Kubernetes responses and real STDIO MCP processes. Package installation requires network access.
- `container` runs `bash scripts/ci_container.sh` against committed image inputs. It checks the build allowlist, restricted startup, secure OIDC route isolation, local FastAPI schema, ADK discovery, A2A version, both MCP transports, synthetic credential rotation and graceful shutdown without external runtime networking or inference. Use [the worktree option](container.md) for local image changes.
- `nginx-workload` runs `bash scripts/ci_nginx_workload.sh` against committed inputs for the [hardened NGINX diagnostic workload image](nginx_workload_image.md). It checks the workload `.dockerignore` allowlist, `linux/amd64` metadata, restricted healthy startup with graceful `SIGQUIT` shutdown and the controlled missing-configuration failure scenario against the same built image ID.

Use the [local commands](../README.md#local-evidence-tools) and validate workflows with `actionlint .github/workflows/*.yml`. Keep human approval on protected main. Require the CI jobs after successful runs and keep the advisory job optional.

## Advisory review

[PR review](../.github/workflows/pr-review.yml) is off by default. On opened, reopened or synchronized PRs targeting main, the job checks the enable flag, repository, alias and same-repository non-fork head before authentication. Only trusted base code runs. Never substitute a PR ref, run PR dependencies or consume CI artifacts in this job.

The job uses read-only contents and PR permissions plus OIDC issuance. The [client](../scripts/pr_review.py) verifies GitHub's merge-base, PR and main tip, makes one authenticated POST to `/review/k8s-ai-agent?head=...`, checks the returned refs and three SHAs, and rechecks the PR and main. Stale or invalid responses fail the advisory job without publishing a recommendation. The hosted response is limited to 64 KiB and 140 seconds, with no retries or redirects. Escaped findings appear only in the Actions summary. Treat them as untrusted advice. The workflow cannot approve, comment or merge.

## Proposed identity changes (operator review only)

The sibling Git AI Agent's `deployment/identity-bootstrap/reviewer.tf` restricts federation to its own repository. Preserve that provider, its subject binding and all planner/deployer inputs. Reconfirm the IDs with `gh api repos/eodgeorge/k8s-ai-agent --jq '[.owner.id,.id]'` before provisioning.

1. In that Terraform root, propose one additional GitHub OIDC provider (for example `github-k8s-pr-main`) in the existing `git-ai-agent-review` pool. Use the same issuer `https://token.actions.githubusercontent.com` and mapping `google.subject = assertion.repository_owner_id + ':' + assertion.repository_id`. Export the new provider's full resource name. Require **all** of these claims together.

   | Claim | Exact value |
   | --- | --- |
   | `repository_owner_id` | `129409230` |
   | `repository_id` | `1477146406` |
   | `event_name` | `pull_request_target` |
   | `ref` | `refs/heads/main` |
   | `base_ref` | `main` |
   | `workflow_ref` | `eodgeorge/k8s-ai-agent/.github/workflows/pr-review.yml@refs/heads/main` |

2. Add one additive `roles/iam.workloadIdentityUser` member to the existing `git-ai-agent-reviewer` service account for `principal://iam.googleapis.com/<review-pool-resource-name>/subject/129409230:1477146406`. Use the full pool name beginning with `projects/<project-number>/locations/global/`. Verify the account already has only the required service-level `roles/run.invoker` access. The existing application Terraform binding is authoritative. No new invoker grant is needed if verified. Cloud Run invocation covers the service, including other allowed aliases. Alias selection in the client is not an IAM boundary.

## Activation sequence (separate approval)

1. Leave review disabled. Review and merge the trusted workflow and script into protected main. Require human review of changes to both. Allow the SHA-pinned checkout and Google auth actions. Keep the default token read-only, permit job-scoped OIDC and deny write tokens and secrets to fork PRs. Mirror the sibling Actions execution policy `ai-proj-pr-review-policy` with enforcement Active for `.github/workflows/pr-review.yml`, allowing only `pull_request_target`. Keep ordinary CI eligible for push and pull_request.
2. Have the infrastructure owner review and apply the isolated identity plan separately. Stop on unrelated trust or deployment changes. Confirm the hosted service's `GIT_AI_REPOSITORIES` includes `"k8s-ai-agent": {"repository":"eodgeorge/k8s-ai-agent","base":"main"}`. Preserve other mappings and deployment inputs. If absent, coordinate a separate operator rollout before enabling.
3. Set these Actions **variables** on `eodgeorge/k8s-ai-agent`. No long-lived credentials are needed.

   | Variable | Value |
   | --- | --- |
   | `GCP_REVIEW_WIF_PROVIDER` | New Kubernetes review provider resource name |
   | `GCP_REVIEWER_SA` | Existing reviewer service account email |
   | `GIT_AI_REVIEW_URL` | Canonical HTTPS Cloud Run origin without path or trailing slash, also the ID token audience |
   | `GIT_AI_REVIEW_ALIAS` | `k8s-ai-agent` |
   | `GIT_AI_PR_REVIEW_ENABLED` | Unset or false until approved, then `true` |

4. After explicit approval for paid review, enable last. Verify a stable same-repository PR's three SHAs and summary, then confirm a fork skips before authentication. To pause, unset the flag and cancel pending runs. Leave merging to a human.
