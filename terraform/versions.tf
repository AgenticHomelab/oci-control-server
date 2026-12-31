terraform {
  required_version = "~> 1.13.0"

  required_providers {
    oci = {
      source  = "registry.opentofu.org/oracle/oci"
      version = "~> 10.1.0"
    }
  }
}
