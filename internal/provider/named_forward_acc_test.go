package provider

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// namedForwardAccConfig returns a config connecting to srv with the given
// forwarding attributes and echoing the result.
func namedForwardAccConfig(srv *namedForwardServer, forwardings string) string {
	return fmt.Sprintf(`
ephemeral "sshtunnel_connection" "test" {
	host = "127.0.0.1"
	port = %[1]d
	user = "terraform"

	auth = {
		private_key = %[2]q
	}

	%[3]s
}

provider "echo" {
	data = ephemeral.sshtunnel_connection.test
}

resource "echo" "test" {}
`, srv.port, srv.privateKey, forwardings)
}

// namedForwardAccProbe returns a resource which connects to the given local port
// while the tunnel is open and writes the response to a file.
func namedForwardAccProbe(name, port, file string) string {
	return fmt.Sprintf(`
resource "terraform_data" %[1]q {
	provisioner "local-exec" {
		interpreter = ["bash", "-c"]
		command     = "exec 3<>/dev/tcp/127.0.0.1/$LOCAL_PORT && cat <&3 > \"$OUTPUT\""
		environment = {
			LOCAL_PORT = %[2]s
			OUTPUT     = %[3]q
		}
	}
}
`, name, port, file)
}

func namedForwardAccCheckFile(file, want string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if string(got) != want {
			return fmt.Errorf("forwarded to %q, want %q", got, want)
		}
		return nil
	}
}

func namedForwardAccCheckPort(value string) error {
	if port, err := strconv.Atoi(value); err != nil || port <= 0 {
		return fmt.Errorf("expected a port, got %q", value)
	}
	return nil
}

func namedForwardAccTest(t *testing.T, steps ...resource.TestStep) {
	t.Helper()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

func TestAccNamedForward_RandomPort(t *testing.T) {
	srv := namedForwardStartServer(t)

	namedForwardAccTest(t, resource.TestStep{
		Config: namedForwardAccConfig(srv, `
	named_local_port_forwardings = {
		db = {
			remote_host = "db.server"
			remote_port = 5432
		}
	}`),
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttrWith("echo.test", "data.named_local_port_forwardings.db.local_port", namedForwardAccCheckPort),
			resource.TestCheckResourceAttr("echo.test", "data.named_local_port_forwardings.db.remote_host", "db.server"),
			resource.TestCheckNoResourceAttr("echo.test", "data.local_port_forwardings.#"),
		),
	})
	srv.expectDisconnected(t)
}

func TestAccNamedForward_FixedPort(t *testing.T) {
	srv := namedForwardStartServer(t)
	port := namedForwardFreePort(t)

	namedForwardAccTest(t, resource.TestStep{
		Config: namedForwardAccConfig(srv, fmt.Sprintf(`
	named_local_port_forwardings = {
		db = {
			local_port  = %d
			remote_host = "db.server"
			remote_port = 5432
		}
	}`, port)),
		Check: resource.TestCheckResourceAttr("echo.test", "data.named_local_port_forwardings.db.local_port", strconv.Itoa(port)),
	})
}

// TestAccNamedForward_Traffic connects through the forwarded ports from within
// the Terraform run, as the tunnel is closed by the time the checks run.
func TestAccNamedForward_Traffic(t *testing.T) {
	srv := namedForwardStartServer(t)
	dir := t.TempDir()
	list, db, cache := filepath.Join(dir, "list"), filepath.Join(dir, "db"), filepath.Join(dir, "cache")

	namedForwardAccTest(t, resource.TestStep{
		Config: namedForwardAccConfig(srv, `
	local_port_forwardings = [{
		remote_host = "list.server"
		remote_port = 1
	}]

	named_local_port_forwardings = {
		db = {
			remote_host = "db.server"
			remote_port = 5432
		}
		cache = {
			remote_host = "cache.server"
			remote_port = 6379
		}
	}`) +
			namedForwardAccProbe("list", `ephemeral.sshtunnel_connection.test.local_port_forwardings[0].local_port`, list) +
			namedForwardAccProbe("db", `ephemeral.sshtunnel_connection.test.named_local_port_forwardings["db"].local_port`, db) +
			namedForwardAccProbe("cache", `ephemeral.sshtunnel_connection.test.named_local_port_forwardings["cache"].local_port`, cache),
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttrWith("echo.test", "data.local_port_forwardings.0.local_port", namedForwardAccCheckPort),
			resource.TestCheckResourceAttrWith("echo.test", "data.named_local_port_forwardings.db.local_port", namedForwardAccCheckPort),
			resource.TestCheckResourceAttrWith("echo.test", "data.named_local_port_forwardings.cache.local_port", namedForwardAccCheckPort),
			namedForwardAccCheckFile(list, "list.server:1"),
			namedForwardAccCheckFile(db, "db.server:5432"),
			namedForwardAccCheckFile(cache, "cache.server:6379"),
		),
	})
	srv.expectDisconnected(t)
}

// TestAccNamedForward_Variable passes the map as variable, which is unknown when
// Terraform validates the config and only known afterwards.
func TestAccNamedForward_Variable(t *testing.T) {
	srv := namedForwardStartServer(t)
	config := func(value string) string {
		return fmt.Sprintf(`
variable "forwardings" {
	type = map(object({
		remote_host = string
		remote_port = number
	}))
	default = %s
}
`, value) + namedForwardAccConfig(srv, `named_local_port_forwardings = var.forwardings`)
	}

	namedForwardAccTest(t,
		resource.TestStep{
			Config:      config(`null`),
			ExpectError: regexp.MustCompile(`At least one of local_port_forwardings`),
		},
		resource.TestStep{
			Config: config(`{ db = { remote_host = "db.server", remote_port = 5432 } }`),
			Check:  resource.TestCheckResourceAttrWith("echo.test", "data.named_local_port_forwardings.db.local_port", namedForwardAccCheckPort),
		},
	)
}

func TestAccNamedForward_Missing(t *testing.T) {
	namedForwardAccTest(t, resource.TestStep{
		Config:      namedForwardAccConfig(namedForwardStartServer(t), ""),
		ExpectError: regexp.MustCompile(`At least one of local_port_forwardings`),
	})
}
