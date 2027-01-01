package provider

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"golang.org/x/crypto/ssh"
)

// kiGenerateKey returns a new private key as PEM and its signer.
func kiGenerateKey(t *testing.T) (string, ssh.Signer) {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate private key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatalf("Failed to marshal private key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("Failed to create signer: %v", err)
	}

	return string(pem.EncodeToMemory(block)), signer
}

// kiServer is an SSH server that only authenticates clients, it rejects all
// channels.
type kiServer struct {
	port int
	// logins counts the successfully authenticated connections.
	logins atomic.Int64
}

// kiStartServer starts a server which asks a question for each of the given
// question and answer pairs, each in its own challenge. If publicKey is set,
// it has to be accepted before.
func kiStartServer(t *testing.T, publicKey ssh.PublicKey, steps [][2]string) *kiServer {
	t.Helper()

	keyboardInteractive := func(_ ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		// OpenSSH sends challenges without questions as well.
		if _, err := client("", "Welcome", nil, nil); err != nil {
			return nil, err
		}
		for _, step := range steps {
			answers, err := client("", "", []string{step[0]}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(answers) != 1 || answers[0] != step[1] {
				return nil, errors.New("wrong answer")
			}
		}
		return &ssh.Permissions{}, nil
	}

	config := &ssh.ServerConfig{}
	if publicKey == nil {
		config.KeyboardInteractiveCallback = keyboardInteractive
	} else {
		config.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !bytes.Equal(key.Marshal(), publicKey.Marshal()) {
				return nil, errors.New("unknown public key")
			}
			return nil, &ssh.PartialSuccessError{
				Next: ssh.ServerAuthCallbacks{KeyboardInteractiveCallback: keyboardInteractive},
			}
		}
	}
	_, hostKey := kiGenerateKey(t)
	config.AddHostKey(hostKey)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start SSH server: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("Listener address is not a TCP address")
	}
	srv := &kiServer{port: tcpAddr.Port}

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go srv.serve(conn, config)
		}
	}()

	return srv
}

func (s *kiServer) serve(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()

	sshConn, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	defer sshConn.Close()
	s.logins.Add(1)

	go ssh.DiscardRequests(reqs)
	for newChannel := range chans {
		_ = newChannel.Reject(ssh.Prohibited, "not supported")
	}
}

func kiConfig(port int, auth string) string {
	return fmt.Sprintf(`
ephemeral "sshtunnel_connection" "test" {
	host = "127.0.0.1"
	port = %d
	user = "terraform"

	auth = {
		%s
	}

	local_port_forwardings = [{
		remote_host = "remote"
		remote_port = 5432
	}]
}

provider "echo" {
	data = ephemeral.sshtunnel_connection.test
}

resource "echo" "test" {}
`, port, auth)
}

func kiTestSuccess(t *testing.T, srv *kiServer, config string) {
	t.Helper()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check:  resource.TestCheckResourceAttrSet("echo.test", "data.local_port_forwardings.0.local_port"),
			},
		},
	})

	if srv.logins.Load() == 0 {
		t.Error("expected at least one successful login")
	}
}

func kiTestError(t *testing.T, srv *kiServer, config string, expected *regexp.Regexp) {
	t.Helper()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      config,
				ExpectError: expected,
			},
		},
	})

	if logins := srv.logins.Load(); logins != 0 {
		t.Errorf("expected no successful login, got %d", logins)
	}
}

func TestAccKeyboardInteractive_PublicKeyThenToken(t *testing.T) {
	key, signer := kiGenerateKey(t)
	srv := kiStartServer(t, signer.PublicKey(), [][2]string{{"Token: ", "123456"}})

	kiTestSuccess(t, srv, kiConfig(srv.port, fmt.Sprintf(`
		private_key = %q
		keyboard_interactive = [{ prompt = "Token:", response = "123456" }]
`, key)))
}

func TestAccKeyboardInteractive_PasswordThenToken(t *testing.T) {
	srv := kiStartServer(t, nil, [][2]string{{"Password: ", "hunter2"}, {"Token: ", "123456"}})

	kiTestSuccess(t, srv, kiConfig(srv.port, `
		keyboard_interactive = [
			{ prompt = "Password:", response = "hunter2" },
			{ prompt = "Token:", response = "123456" },
		]
`))
}

// The token is unknown during validation and the first plan.
func TestAccKeyboardInteractive_TokenFromResource(t *testing.T) {
	srv := kiStartServer(t, nil, [][2]string{{"Token: ", "123456"}})

	kiTestSuccess(t, srv, kiConfig(srv.port, `
		keyboard_interactive = [{ prompt = "Token:", response = terraform_data.token.output }]
`)+`
resource "terraform_data" "token" {
	input = "123456"
}
`)
}

func TestAccKeyboardInteractive_WrongPrompt(t *testing.T) {
	key, signer := kiGenerateKey(t)
	srv := kiStartServer(t, signer.PublicKey(), [][2]string{{"Token: ", "123456"}})

	kiTestError(t, srv, kiConfig(srv.port, fmt.Sprintf(`
		private_key = %q
		keyboard_interactive = [{ prompt = "Password:", response = "123456" }]
`, key)), regexp.MustCompile(`matches\s+the\s+server\s+question\s+"Token:\s+"`))
}

func TestAccKeyboardInteractive_WrongResponse(t *testing.T) {
	srv := kiStartServer(t, nil, [][2]string{{"Token: ", "123456"}})

	kiTestError(t, srv, kiConfig(srv.port, `
		keyboard_interactive = [{ prompt = "Token:", response = "654321" }]
`), regexp.MustCompile(`unable\s+to\s+authenticate`))
}

func TestAccKeyboardInteractive_NoAuthMethod(t *testing.T) {
	srv := kiStartServer(t, nil, nil)

	kiTestError(t, srv, kiConfig(srv.port, ""), regexp.MustCompile(`At\s+least\s+one\s+of\s+private_key`))
}
