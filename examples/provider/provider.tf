terraform {
  required_version = ">= 1.10"

  required_providers {
    sshtunnel = {
      source = "johanneswuerbach/sshtunnel"
    }
  }
}

provider "sshtunnel" {
  # no configuration here
}
