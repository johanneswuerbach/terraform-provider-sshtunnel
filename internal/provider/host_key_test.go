package provider

import (
	"context"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // Needed to test that DSA keys are rejected.
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"golang.org/x/crypto/ssh"
)

func hostKeySigner(t *testing.T, key crypto.Signer, err error) ssh.Signer {
	t.Helper()

	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("Failed to create signer: %v", err)
	}

	return signer
}

func hostKeyEd25519(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	return hostKeySigner(t, key, err)
}

func hostKeyECDSA(t *testing.T) ssh.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return hostKeySigner(t, key, err)
}

func hostKeyRSA(t *testing.T) ssh.Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	return hostKeySigner(t, key, err)
}

// hostKeyAuthorized returns key in authorized_keys format without a newline.
func hostKeyAuthorized(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func hostKeyList(keys ...string) types.List {
	elements := make([]attr.Value, 0, len(keys))
	for _, key := range keys {
		elements = append(elements, types.StringValue(key))
	}

	return types.ListValueMust(types.StringType, elements)
}

func TestParseHostPublicKey(t *testing.T) {
	signer := hostKeyEd25519(t)
	key := hostKeyAuthorized(signer.PublicKey())
	_, encoded, _ := strings.Cut(key, " ")

	cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.HostCert, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatalf("Failed to sign certificate: %v", err)
	}

	// Only the encoding matters here, so the parameters don't have to be a real
	// DSA group as long as they have the expected size.
	dsaKey, err := ssh.NewPublicKey(&dsa.PublicKey{
		Parameters: dsa.Parameters{
			P: new(big.Int).SetBit(big.NewInt(1), 1023, 1),
			Q: new(big.Int).SetBit(big.NewInt(1), 159, 1),
			G: big.NewInt(2),
		},
		Y: big.NewInt(4),
	})
	if err != nil {
		t.Fatalf("Failed to create DSA key: %v", err)
	}

	tests := map[string]struct {
		in      string
		wantErr string
	}{
		"plain":                {in: key},
		"comment":              {in: key + " root@jump server"},
		"trailing newline":     {in: key + " root@jump\n"},
		"trailing CRLF":        {in: key + "\r\n"},
		"empty":                {in: "", wantErr: "key is empty"},
		"whitespace":           {in: " \n", wantErr: "key is empty"},
		"garbage":              {in: "garbage", wantErr: "no key found"},
		"fingerprint":          {in: ssh.FingerprintSHA256(signer.PublicKey()), wantErr: "no key found"},
		"commented out":        {in: "# " + key, wantErr: "no key found"},
		"type mismatch":        {in: "ssh-rsa " + encoded, wantErr: "key type mismatch"},
		"truncated":            {in: key[:len(key)-8], wantErr: "no key found"},
		"two keys":             {in: key + "\n" + key, wantErr: "expected a single line"},
		"carriage return":      {in: key + "\r" + key, wantErr: "expected a single line"},
		"leading garbage line": {in: "garbage\n" + key, wantErr: "expected a single line"},
		"options":              {in: `restrict,command="true" ` + key, wantErr: "unexpected data before the key type"},
		"ssh-keyscan host":     {in: "[jump.example]:2222 " + key, wantErr: "unexpected data before the key type"},
		"certificate":          {in: hostKeyAuthorized(cert), wantErr: "certificates are not supported"},
		"DSA":                  {in: hostKeyAuthorized(dsaKey), wantErr: "ssh-dss keys are insecure"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := parseHostPublicKey(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Expected error containing %q, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}
			if hostKeyAuthorized(got) != key {
				t.Errorf("Expected key %q, got %q", key, hostKeyAuthorized(got))
			}
		})
	}
}

func TestHostKeyAlgorithms(t *testing.T) {
	got := hostKeyAlgorithms([]ssh.PublicKey{
		hostKeyEd25519(t).PublicKey(),
		hostKeyRSA(t).PublicKey(),
		hostKeyEd25519(t).PublicKey(),
		hostKeyRSA(t).PublicKey(),
		hostKeyECDSA(t).PublicKey(),
	})
	want := []string{"ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256"}
	if !slices.Equal(got, want) {
		t.Errorf("Expected algorithms %v, got %v", want, got)
	}
}

func TestHostKeyVerification_Callback(t *testing.T) {
	first, second, other := hostKeyEd25519(t).PublicKey(), hostKeyRSA(t).PublicKey(), hostKeyEd25519(t).PublicKey()

	callback, _, diags := hostKeyVerification(hostKeyList(hostKeyAuthorized(first), hostKeyAuthorized(second)))
	if diags.HasError() {
		t.Fatalf("Unexpected error: %v", diags)
	}

	for _, key := range []ssh.PublicKey{first, second} {
		if err := callback("", nil, key); err != nil {
			t.Errorf("Expected %s key to be accepted, got %v", key.Type(), err)
		}
	}

	err := callback("", nil, other)
	if err == nil {
		t.Fatal("Expected other key to be rejected")
	}
	for _, key := range []ssh.PublicKey{first, second, other} {
		if !strings.Contains(err.Error(), ssh.FingerprintSHA256(key)) {
			t.Errorf("Expected error to contain fingerprint %s, got %v", ssh.FingerprintSHA256(key), err)
		}
	}
}

func TestHostKeyVerification_FailsClosed(t *testing.T) {
	key := types.StringValue(hostKeyAuthorized(hostKeyEd25519(t).PublicKey()))

	tests := map[string]types.List{
		"unknown list":    types.ListUnknown(types.StringType),
		"unknown element": types.ListValueMust(types.StringType, []attr.Value{key, types.StringUnknown()}),
		"null element":    types.ListValueMust(types.StringType, []attr.Value{key, types.StringNull()}),
		"invalid element": types.ListValueMust(types.StringType, []attr.Value{key, types.StringValue("garbage")}),
		"empty list":      hostKeyList(),
	}
	for name, list := range tests {
		t.Run(name, func(t *testing.T) {
			callback, _, diags := hostKeyVerification(list)
			if !diags.HasError() {
				t.Error("Expected an error")
			}
			if callback != nil {
				t.Error("Expected no callback")
			}
		})
	}
}

func TestHostKeyVerification_Unset(t *testing.T) {
	callback, algorithms, diags := hostKeyVerification(types.ListNull(types.StringType))
	if diags.HasError() {
		t.Fatalf("Unexpected error: %v", diags)
	}
	if algorithms != nil {
		t.Errorf("Expected default algorithms, got %v", algorithms)
	}
	if err := callback("", nil, hostKeyEd25519(t).PublicKey()); err != nil {
		t.Errorf("Expected any key to be accepted, got %v", err)
	}
}

// hostKeyObject returns an object of the given type with all attributes that
// aren't part of values set to null.
func hostKeyObject(t *testing.T, typ tftypes.Type, values map[string]tftypes.Value) tftypes.Value {
	t.Helper()

	objectType, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("Expected an object type, got %s", typ)
	}

	attributes := map[string]tftypes.Value{}
	for name, attributeType := range objectType.AttributeTypes {
		attributes[name] = tftypes.NewValue(attributeType, nil)
	}
	for name, value := range values {
		attributes[name] = value
	}

	return tftypes.NewValue(objectType, attributes)
}

func TestConnectionEphemeralResource_ValidateConfig_HostPublicKeys(t *testing.T) {
	ctx := context.Background()
	listType := tftypes.List{ElementType: tftypes.String}
	list := func(elements ...any) tftypes.Value {
		values := make([]tftypes.Value, 0, len(elements))
		for _, element := range elements {
			values = append(values, tftypes.NewValue(tftypes.String, element))
		}
		return tftypes.NewValue(listType, values)
	}
	key := hostKeyAuthorized(hostKeyEd25519(t).PublicKey())

	tests := map[string]struct {
		keys    tftypes.Value
		wantErr string
	}{
		"unset":                       {keys: tftypes.NewValue(listType, nil)},
		"valid":                       {keys: list(key, key+" comment\n")},
		"unknown list":                {keys: tftypes.NewValue(listType, tftypes.UnknownValue)},
		"unknown element":             {keys: list(key, tftypes.UnknownValue)},
		"only unknown element":        {keys: list(tftypes.UnknownValue)},
		"empty list":                  {keys: list(), wantErr: "must contain at least one key"},
		"null element":                {keys: list(key, nil), wantErr: "must not be null"},
		"invalid element":             {keys: list(key, "garbage"), wantErr: "Invalid host public key"},
		"invalid and unknown element": {keys: list(tftypes.UnknownValue, "garbage"), wantErr: "Invalid host public key"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			r := &ConnectionEphemeralResource{}
			schemaResp := &ephemeral.SchemaResponse{}
			r.Schema(ctx, ephemeral.SchemaRequest{}, schemaResp)

			typ := schemaResp.Schema.Type().TerraformType(ctx)
			objectType, ok := typ.(tftypes.Object)
			if !ok {
				t.Fatalf("Expected an object type, got %s", typ)
			}

			config := hostKeyObject(t, objectType, map[string]tftypes.Value{
				"host": tftypes.NewValue(tftypes.String, "localhost"),
				"port": tftypes.NewValue(tftypes.Number, 22),
				"user": tftypes.NewValue(tftypes.String, "test"),
				"auth": hostKeyObject(t, objectType.AttributeTypes["auth"], map[string]tftypes.Value{
					"private_key": tftypes.NewValue(tftypes.String, "key"),
				}),
				"host_public_keys":       tt.keys,
				"local_port_forwardings": tftypes.NewValue(objectType.AttributeTypes["local_port_forwardings"], []tftypes.Value{}),
			})

			resp := &ephemeral.ValidateConfigResponse{}
			r.ValidateConfig(ctx, ephemeral.ValidateConfigRequest{
				Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: config},
			}, resp)

			if tt.wantErr == "" {
				if resp.Diagnostics.HasError() {
					t.Fatalf("Unexpected error: %v", resp.Diagnostics)
				}
				return
			}
			if resp.Diagnostics.ErrorsCount() != 1 || !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), tt.wantErr) {
				t.Fatalf("Expected a single error containing %q, got %v", tt.wantErr, resp.Diagnostics)
			}
		})
	}
}
