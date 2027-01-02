---
page_title: "Manage a private RDS database through a bastion host"
description: |-
  Use an ephemeral SSH tunnel to manage databases, roles and grants on a private AWS RDS instance with Terraform.
---

# Manage a private RDS database through a bastion host

An RDS instance in a private subnet can't be reached from your laptop or CI runner, so providers like `postgresql` can't connect to it. This guide opens an SSH tunnel through a bastion host for the duration of each plan and apply. There is no script to run beforehand and no tunnel left open afterwards.

```text
Terraform -> 127.0.0.1:<random port> -> bastion host -> RDS:5432
```

## Requirements

* Terraform 1.10 or later, or OpenTofu 1.11 or later.
* An existing RDS for PostgreSQL instance and a bastion host that can reach it. The security group of the instance has to allow port 5432 from the bastion host.
* SSH access to the bastion host, with TCP forwarding enabled (`AllowTcpForwarding`, the OpenSSH default).

Keep this configuration separate from the one creating the instance and the bastion host. Terraform has to connect to the database during plan, which isn't possible while the instance or bastion host don't exist yet.

## Get the host key of the bastion host

Without the host key, the provider can't tell whether it is talking to your bastion host. Copy the public key from the bastion host, e.g. the content of `/etc/ssh/ssh_host_ed25519_key.pub`, and save it as `bastion_host_key.pub` next to your configuration. It isn't secret and can be committed.

`ssh-keyscan -t ed25519 bastion.example.com` prints the same key with a leading host name, which has to be removed. Only use it over a network you trust, as it doesn't verify the server either.

## Configuration

This example assumes that [RDS manages the master password](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html) in Secrets Manager. It is read using an ephemeral resource, so it isn't stored in the state.

```terraform
terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
    postgresql = {
      source = "cyrilgdn/postgresql"
    }
    sshtunnel = {
      source  = "johanneswuerbach/sshtunnel"
      version = ">= 0.4.0"
    }
  }
}

variable "bastion_private_key" {
  type      = string
  sensitive = true
  ephemeral = true
}

data "aws_db_instance" "main" {
  db_instance_identifier = "main"
}

ephemeral "aws_secretsmanager_secret_version" "master" {
  secret_id = data.aws_db_instance.main.master_user_secret[0].secret_arn
}

ephemeral "sshtunnel_connection" "bastion" {
  host = "bastion.example.com"
  port = 22
  user = "ec2-user"

  auth = {
    private_key = var.bastion_private_key
  }
  host_public_keys = [file("${path.module}/bastion_host_key.pub")]

  named_local_port_forwardings = {
    db = {
      remote_host = data.aws_db_instance.main.address
      remote_port = data.aws_db_instance.main.port
    }
  }
}

provider "postgresql" {
  host      = "127.0.0.1"
  port      = ephemeral.sshtunnel_connection.bastion.named_local_port_forwardings["db"].local_port
  username  = data.aws_db_instance.main.master_username
  password  = jsondecode(ephemeral.aws_secretsmanager_secret_version.master.secret_string)["password"]
  sslmode   = "require"
  superuser = false
}

resource "postgresql_role" "app" {
  name = "app"
}

resource "postgresql_database" "app" {
  name  = "app"
  owner = postgresql_role.app.name
}
```

`superuser = false` is needed because the RDS master user isn't a PostgreSQL superuser.

Pass the private key as an environment variable. The variable is ephemeral, so it has to be set for both commands:

```shell
export TF_VAR_bastion_private_key="$(cat ~/.ssh/bastion)"

terraform plan -out=plan
terraform apply plan
```

## Verify the certificate of the database

`sslmode = "require"` encrypts the connection, but doesn't verify the certificate. To verify that it was issued by AWS, download the [RDS certificate bundle](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html) and use `verify-ca`:

```terraform
provider "postgresql" {
  # ...
  sslmode     = "verify-ca"
  sslrootcert = "${path.module}/global-bundle.pem"
}
```

`verify-full` fails, as it also compares the host name, and the provider connects to `127.0.0.1` instead of the RDS endpoint.

## Several databases

Add more entries to `named_local_port_forwardings` to reach several instances over the same SSH connection. Each gets its own local port:

```terraform
named_local_port_forwardings = {
  db = {
    remote_host = "main.abc123.eu-central-1.rds.amazonaws.com"
    remote_port = 5432
  }
  reporting = {
    remote_host = "reporting.abc123.eu-central-1.rds.amazonaws.com"
    remote_port = 3306
  }
}
```

The tunnel isn't specific to PostgreSQL or RDS. Any provider that lets you set the host and port works the same way.

## Troubleshooting

* `host key mismatch`: The server presented a different key than the one in `host_public_keys`. If the bastion host was recreated, it has a new key. Otherwise find out why before you replace it.
* `no common algorithm for host key`: The server has no key of the type you listed, e.g. only RSA instead of Ed25519.
* `unable to authenticate`: The user or private key is wrong. Keys protected by a passphrase aren't supported.
* `connection reset by peer` or `EOF` from the database provider: The tunnel is open, but the bastion host can't reach the database. Check the security group of the instance. If the database is just slow to start, set `retry_attempts` and `retry_delay` on the forwarding.
