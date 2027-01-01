package provider

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"golang.org/x/crypto/ssh"
)

// hostKeyServer is an SSH server that accepts any client key.
type hostKeyServer struct {
	port int
	// authAttempts counts how often a client tried to authenticate, which it
	// must not do before it has verified the host key.
	authAttempts atomic.Int64
}

func hostKeyStartServer(t *testing.T, hostKeys ...ssh.Signer) *hostKeyServer {
	t.Helper()

	server := &hostKeyServer{}
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			server.authAttempts.Add(1)
			return nil, nil
		},
	}
	for _, hostKey := range hostKeys {
		config.AddHostKey(hostKey)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start SSH server: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("Expected a TCP address, got %T", listener.Addr())
	}
	server.port = addr.Port

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			go func() {
				defer conn.Close()

				_, chans, reqs, err := ssh.NewServerConn(conn, config)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newChannel := range chans {
					_ = newChannel.Reject(ssh.Prohibited, "not supported")
				}
			}()
		}
	}()

	return server
}

type hostKeyScenario struct {
	serverKeys []ssh.Signer
	// pinned is the value of host_public_keys, nil leaves it unset.
	pinned []string
	// wantErr lists strings that have to be part of the error.
	wantErr []string
}

func hostKeyScenarios(t *testing.T) map[string]hostKeyScenario {
	t.Helper()

	ed25519Key, ecdsaKey, rsaKey, otherKey := hostKeyEd25519(t), hostKeyECDSA(t), hostKeyRSA(t), hostKeyEd25519(t)
	all := []ssh.Signer{ecdsaKey, rsaKey, ed25519Key}
	pin := func(signers ...ssh.Signer) []string {
		var keys []string
		for _, signer := range signers {
			keys = append(keys, string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
		}
		return keys
	}

	rsaAlgorithmSigner, ok := rsaKey.(ssh.AlgorithmSigner)
	if !ok {
		t.Fatalf("Expected an algorithm signer, got %T", rsaKey)
	}
	rsaSHA1Key, err := ssh.NewSignerWithAlgorithms(rsaAlgorithmSigner, []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatalf("Failed to restrict signer: %v", err)
	}

	return map[string]hostKeyScenario{
		"unset": {serverKeys: []ssh.Signer{ed25519Key}},
		"match": {serverKeys: []ssh.Signer{ed25519Key}, pinned: pin(ed25519Key)},
		"match any": {
			serverKeys: []ssh.Signer{ed25519Key},
			pinned:     pin(otherKey, ed25519Key),
		},
		"mismatch": {
			serverKeys: []ssh.Signer{ed25519Key},
			pinned:     pin(otherKey),
			wantErr: []string{
				"host key mismatch",
				ssh.FingerprintSHA256(ed25519Key.PublicKey()),
				ssh.FingerprintSHA256(otherKey.PublicKey()),
			},
		},
		// By default, the client prefers ECDSA over RSA over Ed25519.
		"non-preferred Ed25519 pinned": {serverKeys: all, pinned: pin(ed25519Key)},
		"non-preferred RSA pinned":     {serverKeys: all, pinned: pin(rsaKey)},
		"RSA pinned":                   {serverKeys: []ssh.Signer{rsaKey}, pinned: pin(rsaKey)},
		"RSA with SHA-1 only": {
			serverKeys: []ssh.Signer{rsaSHA1Key},
			pinned:     pin(rsaKey),
			wantErr:    []string{"no common algorithm for host key"},
		},
		"key type not available": {
			serverKeys: []ssh.Signer{rsaKey},
			pinned:     pin(ed25519Key),
			wantErr:    []string{"no common algorithm for host key"},
		},
	}
}

func hostKeyClientPrivateKey(t *testing.T) string {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate client key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatalf("Failed to marshal client key: %v", err)
	}

	return string(pem.EncodeToMemory(block))
}

// TestHostKeyVerification_Dial covers the handshake without requiring Terraform.
func TestHostKeyVerification_Dial(t *testing.T) {
	for name, scenario := range hostKeyScenarios(t) {
		t.Run(name, func(t *testing.T) {
			if scenario.pinned == nil {
				t.Skip("Covered by TestHostKeyVerification_Unset")
			}

			server := hostKeyStartServer(t, scenario.serverKeys...)
			callback, algorithms, diags := hostKeyVerification(hostKeyList(scenario.pinned...))
			if diags.HasError() {
				t.Fatalf("Unexpected error: %v", diags)
			}

			client, err := ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", server.port), &ssh.ClientConfig{
				User:              "test",
				Auth:              []ssh.AuthMethod{ssh.PublicKeys(hostKeyEd25519(t))},
				HostKeyCallback:   callback,
				HostKeyAlgorithms: algorithms,
				Timeout:           10 * time.Second,
			})
			if err == nil {
				_ = client.Close()
			}

			if scenario.wantErr == nil {
				if err != nil {
					t.Fatalf("Unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("Expected the connection to be refused")
			}
			for _, want := range scenario.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Expected error containing %q, got %v", want, err)
				}
			}
		})
	}
}

// hostKeyTerraformConfig returns a configuration connecting to the server on
// the given port, with hostPublicKeys being an additional attribute or empty.
func hostKeyTerraformConfig(t *testing.T, port int, hostPublicKeys string) string {
	t.Helper()

	return fmt.Sprintf(`
ephemeral "sshtunnel_connection" "test" {
	host = "127.0.0.1"
	port = %[1]d
	user = "test"

	auth = {
		private_key = %[2]q
	}

	%[3]s

	local_port_forwardings = [{
		remote_host = "remote"
		remote_port = 5432
	}]
}

provider "echo" {
	data = ephemeral.sshtunnel_connection.test
}

resource "echo" "test" {}
`, port, hostKeyClientPrivateKey(t), hostPublicKeys)
}

func TestAccEphemeralConnection_HostPublicKeys(t *testing.T) {
	for name, scenario := range hostKeyScenarios(t) {
		t.Run(name, func(t *testing.T) {
			server := hostKeyStartServer(t, scenario.serverKeys...)

			attribute := ""
			if scenario.pinned != nil {
				var keys []string
				for _, key := range scenario.pinned {
					keys = append(keys, fmt.Sprintf("%q", key))
				}
				attribute = fmt.Sprintf("host_public_keys = [%s]", strings.Join(keys, ", "))
			}

			step := resource.TestStep{
				Config: hostKeyTerraformConfig(t, server.port, attribute),
				Check:  resource.TestCheckResourceAttrSet("echo.test", "data.local_port_forwardings.0.local_port"),
			}
			if scenario.wantErr != nil {
				// Terraform wraps long lines, so don't rely on specific whitespace.
				var patterns []string
				for _, want := range scenario.wantErr {
					patterns = append(patterns, strings.ReplaceAll(regexp.QuoteMeta(want), " ", `\s+`))
				}
				step.Check = nil
				step.ExpectError = regexp.MustCompile("(?s)" + strings.Join(patterns, ".*"))
			}

			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testAccPreCheck(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps:                    []resource.TestStep{step},
			})

			if attempts := server.authAttempts.Load(); (attempts > 0) != (scenario.wantErr == nil) {
				t.Errorf("Unexpected number of authentication attempts: %d", attempts)
			}
		})
	}
}

func TestAccEphemeralConnection_HostPublicKeysInvalid(t *testing.T) {
	server := hostKeyStartServer(t, hostKeyEd25519(t))

	tests := map[string]struct {
		attribute string
		wantErr   string
	}{
		"empty list":      {attribute: `host_public_keys = []`, wantErr: `must\s+contain\s+at\s+least\s+one\s+key`},
		"null element":    {attribute: `host_public_keys = [null]`, wantErr: `must\s+not\s+be\s+null`},
		"invalid element": {attribute: `host_public_keys = ["garbage"]`, wantErr: `Invalid\s+host\s+public\s+key`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testAccPreCheck(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{
					{
						Config:      hostKeyTerraformConfig(t, server.port, tt.attribute),
						ExpectError: regexp.MustCompile(tt.wantErr),
					},
				},
			})
		})
	}
}

// TestAccEphemeralConnection_HostPublicKeysUnknown uses a key that is only known
// after another resource has been created.
func TestAccEphemeralConnection_HostPublicKeysUnknown(t *testing.T) {
	hostKey, otherKey := hostKeyEd25519(t), hostKeyEd25519(t)

	tests := map[string]struct {
		pinned  ssh.Signer
		wantErr *regexp.Regexp
	}{
		"match":    {pinned: hostKey},
		"mismatch": {pinned: otherKey, wantErr: regexp.MustCompile(`host\s+key\s+mismatch`)},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			server := hostKeyStartServer(t, hostKey)

			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testAccPreCheck(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{
					{
						Config: hostKeyTerraformConfig(t, server.port, "host_public_keys = [terraform_data.key.output]") + fmt.Sprintf(`
resource "terraform_data" "key" {
	input = %q
}
`, hostKeyAuthorized(tt.pinned.PublicKey())),
						ExpectError: tt.wantErr,
					},
				},
			})
		})
	}
}
