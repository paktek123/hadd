# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT
#
# Controller configuration for compose.yaml. It holds no secrets: the keys are
# in secrets/controller-kms.hcl and the database URL in secrets/db-url.

controller {
  name        = "compose-controller"
  description = "hadd controller (Docker Compose)"

  database {
    url = "file:///run/secrets/db-url"
  }

  # The name the worker uses to reach the controller.
  public_cluster_addr = "controller"
}

listener "tcp" {
  address       = "0.0.0.0:9200"
  purpose       = "api"
  tls_cert_file = "/run/secrets/tls-cert"
  tls_key_file  = "/run/secrets/tls-key"
}

listener "tcp" {
  address = "0.0.0.0:9201"
  purpose = "cluster"
}

# Health checks, reachable only from inside the container.
listener "tcp" {
  address     = "127.0.0.1:9203"
  purpose     = "ops"
  tls_disable = true
}
