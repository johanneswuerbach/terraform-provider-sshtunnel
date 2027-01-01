package provider

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// namedForwardTimeout bounds every blocking assertion so a regression fails fast.
const namedForwardTimeout = 5 * time.Second

// namedForwardServer is an in-process SSH server. Instead of connecting to the
// requested remote, it answers each direct-tcpip channel with the requested
// address, so tests can tell which remote a forwarding ends up at.
type namedForwardServer struct {
	port       int
	privateKey string

	// conns is the number of currently established SSH connections.
	conns atomic.Int64
	// accepted is the number of SSH connections established so far.
	accepted atomic.Int64
}

func namedForwardStartServer(t *testing.T) *namedForwardServer {
	t.Helper()

	hostSigner, _ := namedForwardGenerateKey(t)
	clientSigner, clientKey := namedForwardGenerateKey(t)

	config := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !bytes.Equal(key.Marshal(), clientSigner.PublicKey().Marshal()) {
				return nil, fmt.Errorf("unknown public key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	config.AddHostKey(hostSigner)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start SSH server: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	srv := &namedForwardServer{
		port:       namedForwardPort(t, listener),
		privateKey: clientKey,
	}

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

func (s *namedForwardServer) serve(conn net.Conn, config *ssh.ServerConfig) {
	sshConn, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer sshConn.Close()

	s.accepted.Add(1)
	s.conns.Add(1)
	defer s.conns.Add(-1)

	go ssh.DiscardRequests(reqs)

	for newChannel := range chans {
		// See RFC 4254, section 7.2.
		var target struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if err := ssh.Unmarshal(newChannel.ExtraData(), &target); err != nil || newChannel.ChannelType() != "direct-tcpip" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "unsupported channel")
			continue
		}

		channel, requests, err := newChannel.Accept()
		if err != nil {
			return
		}
		go ssh.DiscardRequests(requests)

		_, _ = fmt.Fprintf(channel, "%s:%d", target.Host, target.Port)
		_ = channel.Close()
	}
}

// expectDisconnected asserts that the provider has connected and that all its
// connections are closed again.
func (s *namedForwardServer) expectDisconnected(t *testing.T) {
	t.Helper()

	if s.accepted.Load() == 0 {
		t.Error("expected at least one SSH connection")
	}

	for deadline := time.Now().Add(namedForwardTimeout); s.conns.Load() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d SSH connections are still open", s.conns.Load())
		}
	}
}

func namedForwardGenerateKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("Failed to create signer: %v", err)
	}

	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatalf("Failed to marshal key: %v", err)
	}

	return signer, string(pem.EncodeToMemory(block))
}

// namedForwardListen listens on a random port on the same host as the provider,
// so that the port is taken for the provider while the listener is open.
func namedForwardListen(t *testing.T) net.Listener {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	return listener
}

// namedForwardFreePort returns a port that was free a moment ago.
func namedForwardFreePort(t *testing.T) int {
	t.Helper()

	listener := namedForwardListen(t)
	_ = listener.Close()

	return namedForwardPort(t, listener)
}

func namedForwardPort(t *testing.T, listener net.Listener) int {
	t.Helper()

	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("Unexpected listener address %v", listener.Addr())
	}

	return addr.Port
}

// namedForwardExpectRemote asserts that connections to the local port end up at
// the given remote.
func namedForwardExpectRemote(t *testing.T, port int, want string) {
	t.Helper()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), namedForwardTimeout)
	if err != nil {
		t.Fatalf("Failed to connect to forwarded port: %v", err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(namedForwardTimeout)); err != nil {
		t.Fatalf("Failed to set deadline: %v", err)
	}

	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("Failed to read from forwarded port: %v", err)
	}

	if string(got) != want {
		t.Errorf("port %d is forwarded to %q, want %q", port, got, want)
	}
}

// namedForwardExpectClosed asserts that nothing listens on the local port.
func namedForwardExpectClosed(t *testing.T, port int) {
	t.Helper()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), namedForwardTimeout)
	if err == nil {
		_ = conn.Close()
		t.Errorf("port %d is still open", port)
	}
}
