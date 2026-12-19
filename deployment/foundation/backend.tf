terraform {
  backend "gcs" {
    bucket = "ai-proj-k8s-dev-tfstate-334624550260"
    prefix = "ai-proj-k8s-dev/foundation"
  }
}
