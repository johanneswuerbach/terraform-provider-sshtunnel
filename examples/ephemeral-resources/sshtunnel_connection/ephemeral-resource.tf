
# Connect to a private database server through a jump server using an SSH tunnel.
#
# An equivalent SSH command would be:
# `ssh -L 15432:db.server:5432 -p 2222 jump@ssh.jump.server -i jump.key`

ephemeral "sshtunnel_connection" "internal_db" {
  host = "ssh.jump.server"
  port = 2222
  user = "jump"

  auth = {
    private_key = file("jump.key")
  }

  # Only connect if the server presents this host key, e.g. a copy of
  # /etc/ssh/ssh_host_ed25519_key.pub from the jump server.
  host_public_keys = [file("jump_host_key.pub")]

  local_port_forwardings = [{
    local_port  = 15432
    remote_host = "db.server"
    remote_port = 5432
  }]
}

# Configure the database provider to connect to the database server through the SSH tunnel.
provider "postgresql" {
  host = "localhost"
  port = ephemeral.sshtunnel_connection.internal_db.local_port_forwardings[0].local_port

  # ...
}

# Connect through a jump server that asks for an MFA token after the public key was accepted.
# An ephemeral variable is not stored in a saved plan, so a new token can be passed on apply.
variable "mfa_token" {
  type      = string
  sensitive = true
  ephemeral = true
}

ephemeral "sshtunnel_connection" "internal_db_mfa" {
  host = "ssh.jump.server"
  port = 2222
  user = "jump"

  auth = {
    private_key = file("jump.key")
    keyboard_interactive = [{
      prompt   = "Token:"
      response = var.mfa_token
    }]
  }

  local_port_forwardings = [{
    remote_host = "db.server"
    remote_port = 5432
  }]
}

# Forwardings can also be named, which allows referencing them by name instead of position.
ephemeral "sshtunnel_connection" "internal_services" {
  host = "ssh.jump.server"
  port = 2222
  user = "jump"

  auth = {
    private_key = file("jump.key")
  }

  named_local_port_forwardings = {
    db = {
      remote_host = "db.server"
      remote_port = 5432
    }
    cache = {
      remote_host = "cache.server"
      remote_port = 6379
    }
  }
}

provider "postgresql" {
  alias = "named"
  host  = "localhost"
  port  = ephemeral.sshtunnel_connection.internal_services.named_local_port_forwardings["db"].local_port

  # ...
}
