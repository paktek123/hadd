# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT
#
# Worker configuration for compose.yaml. It holds no secrets: the worker-auth
# key is in secrets/worker-kms.hcl.

worker {
  name              = "compose-worker"
  description       = "hadd worker (Docker Compose)"
  public_addr       = "env://HADD_WORKER_PUBLIC_ADDR"
  initial_upstreams = ["controller:9201"]
}

listener "tcp" {
  address = "0.0.0.0:9202"
  purpose = "proxy"
}
