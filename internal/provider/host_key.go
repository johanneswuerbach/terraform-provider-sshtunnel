package provider

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"golang.org/x/crypto/ssh"
)

const hostPublicKeysAttribute = "host_public_keys"

// hostKeyVerification returns the host key callback and the host key algorithms
// to connect with. Verification is only disabled if hostPublicKeys is null, any
// other value that doesn't yield usable keys is an error.
func hostKeyVerification(hostPublicKeys types.List) (ssh.HostKeyCallback, []string, diag.Diagnostics) {
	if hostPublicKeys.IsNull() {
		return ssh.InsecureIgnoreHostKey(), nil, nil
	}

	keys, unknown, diags := parseHostPublicKeys(hostPublicKeys)
	if unknown {
		diags.AddAttributeError(path.Root(hostPublicKeysAttribute), "Host Public Key Error",
			"Unable to verify the server, as host_public_keys contains values that are not known yet.")
	}
	if diags.HasError() {
		return nil, nil, diags
	}

	return acceptHostKeys(keys), hostKeyAlgorithms(keys), diags
}

// parseHostPublicKeys parses all known elements of a non-null host_public_keys
// value and reports whether any part of the value is unknown.
func parseHostPublicKeys(hostPublicKeys types.List) ([]ssh.PublicKey, bool, diag.Diagnostics) {
	var diags diag.Diagnostics

	if hostPublicKeys.IsUnknown() {
		return nil, true, diags
	}

	attrPath := path.Root(hostPublicKeysAttribute)
	elements := hostPublicKeys.Elements()
	if len(elements) == 0 {
		diags.AddAttributeError(attrPath, "Host Public Key Error",
			"host_public_keys must contain at least one key. Remove the attribute to connect without verifying the server.")
		return nil, false, diags
	}

	keys := make([]ssh.PublicKey, 0, len(elements))
	unknown := false
	for i, element := range elements {
		if element.IsUnknown() {
			unknown = true
			continue
		}

		value, ok := element.(types.String)
		if !ok || value.IsNull() {
			diags.AddAttributeError(attrPath.AtListIndex(i), "Host Public Key Error", "Host public key must not be null.")
			continue
		}

		key, err := parseHostPublicKey(value.ValueString())
		if err != nil {
			diags.AddAttributeError(attrPath.AtListIndex(i), "Host Public Key Error", fmt.Sprintf("Invalid host public key: %s", err))
			continue
		}
		keys = append(keys, key)
	}

	return keys, unknown, diags
}

// parseHostPublicKey parses a single public key in authorized_keys format. It is
// stricter than ssh.ParseAuthorizedKey, which skips lines it can't parse and
// leaves it to the caller to notice options and further lines.
func parseHostPublicKey(s string) (ssh.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("key is empty")
	}
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("expected a single line, use one list element per key")
	}

	key, _, options, _, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return nil, err
	}
	if len(options) > 0 {
		return nil, errors.New("unexpected data before the key type, remove any leading host name or options")
	}
	if _, ok := key.(*ssh.Certificate); ok {
		return nil, fmt.Errorf("certificates are not supported, got %s", key.Type())
	}
	if key.Type() == "ssh-dss" {
		return nil, fmt.Errorf("%s keys are insecure and not supported", key.Type())
	}

	return key, nil
}

// hostKeyAlgorithms returns the algorithms a server can use to prove possession
// of one of the keys. Without this restriction, a server with several host keys
// might present one of a different type than the accepted ones.
func hostKeyAlgorithms(keys []ssh.PublicKey) []string {
	var algorithms []string
	for _, key := range keys {
		keyAlgorithms := []string{key.Type()}
		if key.Type() == ssh.KeyAlgoRSA {
			// The ssh-rsa key type doubles as the name of the SHA-1 based
			// signature algorithm, only allow its SHA-2 successors.
			keyAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
		}

		for _, algorithm := range keyAlgorithms {
			if !slices.Contains(algorithms, algorithm) {
				algorithms = append(algorithms, algorithm)
			}
		}
	}

	return algorithms
}

// acceptHostKeys returns a callback accepting any of the given keys.
func acceptHostKeys(keys []ssh.PublicKey) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, serverKey ssh.PublicKey) error {
		accepted := make([]string, 0, len(keys))
		for _, key := range keys {
			if bytes.Equal(key.Marshal(), serverKey.Marshal()) {
				return nil
			}
			accepted = append(accepted, describeHostKey(key))
		}

		return fmt.Errorf("host key mismatch: server presented %s, but host_public_keys only accepts %s",
			describeHostKey(serverKey), strings.Join(accepted, ", "))
	}
}

func describeHostKey(key ssh.PublicKey) string {
	return fmt.Sprintf("%s %s", key.Type(), ssh.FingerprintSHA256(key))
}
