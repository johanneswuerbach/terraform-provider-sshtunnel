package provider

import (
	"context"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

const namedForwardTypeName = "sshtunnel_connection"

// namedForwardAttrs are the attributes of an object, omitted ones are null.
type namedForwardAttrs map[string]any

// namedForwardSchemaType returns the type of the ephemeral resource.
func namedForwardSchemaType(t *testing.T) tftypes.Object {
	t.Helper()

	resp := &ephemeral.SchemaResponse{}
	NewConnectionEphemeralResource().Schema(context.Background(), ephemeral.SchemaRequest{}, resp)

	typ, ok := resp.Schema.Type().TerraformType(context.Background()).(tftypes.Object)
	if !ok {
		t.Fatal("schema is not an object")
	}

	return typ
}

// namedForwardValue converts v to a value of the given type.
func namedForwardValue(t *testing.T, typ tftypes.Type, v any) tftypes.Value {
	t.Helper()

	switch v := v.(type) {
	case namedForwardAttrs:
		switch typ := typ.(type) {
		case tftypes.Object:
			for name := range v {
				if _, ok := typ.AttributeTypes[name]; !ok {
					t.Fatalf("unknown attribute %q", name)
				}
			}
			values := map[string]tftypes.Value{}
			for name, attrType := range typ.AttributeTypes {
				values[name] = namedForwardValue(t, attrType, v[name])
			}
			return tftypes.NewValue(typ, values)
		case tftypes.Map:
			values := map[string]tftypes.Value{}
			for name, element := range v {
				values[name] = namedForwardValue(t, typ.ElementType, element)
			}
			return tftypes.NewValue(typ, values)
		}
	case []any:
		if typ, ok := typ.(tftypes.List); ok {
			values := []tftypes.Value{}
			for _, element := range v {
				values = append(values, namedForwardValue(t, typ.ElementType, element))
			}
			return tftypes.NewValue(typ, values)
		}
	}

	// Scalars, nil and tftypes.UnknownValue.
	return tftypes.NewValue(typ, v)
}

// namedForwardConfig returns a config connecting to srv with the given
// additional attributes.
func namedForwardConfig(t *testing.T, srv *namedForwardServer, attrs namedForwardAttrs) *tfprotov6.DynamicValue {
	t.Helper()

	all := namedForwardAttrs{
		"host": "127.0.0.1",
		"port": srv.port,
		"user": "terraform",
		"auth": namedForwardAttrs{"private_key": srv.privateKey},
	}
	for name, value := range attrs {
		all[name] = value
	}

	typ := namedForwardSchemaType(t)
	config, err := tfprotov6.NewDynamicValue(typ, namedForwardValue(t, typ, all))
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}

	return &config
}

// namedForwardProvider returns a configured provider server.
func namedForwardProvider(t *testing.T) tfprotov6.ProviderServer {
	t.Helper()

	server := providerserver.NewProtocol6(New("test")())()

	typ := tftypes.Object{AttributeTypes: map[string]tftypes.Type{}}
	config, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, map[string]tftypes.Value{}))
	if err != nil {
		t.Fatalf("Failed to create provider config: %v", err)
	}

	resp, err := server.ConfigureProvider(context.Background(), &tfprotov6.ConfigureProviderRequest{Config: &config})
	if err != nil {
		t.Fatalf("Failed to configure provider: %v", err)
	}
	namedForwardExpectError(t, resp.Diagnostics, "")

	return server
}

// namedForwardExpectError asserts that there is an error containing want, or no
// error at all if want is empty.
func namedForwardExpectError(t *testing.T, diags []*tfprotov6.Diagnostic, want string) {
	t.Helper()

	var got []string
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			got = append(got, d.Summary+": "+d.Detail)
		}
	}

	if want == "" {
		if len(got) != 0 {
			t.Fatalf("unexpected errors: %q", got)
		}
		return
	}

	if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, want) }) {
		t.Fatalf("got errors %q, want one containing %q", got, want)
	}
}

// namedForwardOpen opens the connection and returns its result, closing it again
// at the end of the test.
func namedForwardOpen(t *testing.T, config *tfprotov6.DynamicValue) tftypes.Value {
	t.Helper()

	server := namedForwardProvider(t)

	resp, err := server.OpenEphemeralResource(context.Background(), &tfprotov6.OpenEphemeralResourceRequest{
		TypeName: namedForwardTypeName,
		Config:   config,
	})
	if err != nil {
		t.Fatalf("Failed to open: %v", err)
	}
	namedForwardExpectError(t, resp.Diagnostics, "")

	t.Cleanup(func() {
		closeResp, err := server.CloseEphemeralResource(context.Background(), &tfprotov6.CloseEphemeralResourceRequest{
			TypeName: namedForwardTypeName,
			Private:  resp.Private,
		})
		if err != nil {
			t.Fatalf("Failed to close: %v", err)
		}
		namedForwardExpectError(t, closeResp.Diagnostics, "")
	})

	result, err := resp.Result.Unmarshal(namedForwardSchemaType(t))
	if err != nil {
		t.Fatalf("Failed to unmarshal result: %v", err)
	}

	return result
}

// namedForwardResultAt returns the part of the result at the given path.
func namedForwardResultAt(t *testing.T, result tftypes.Value, path *tftypes.AttributePath) tftypes.Value {
	t.Helper()

	v, _, err := tftypes.WalkAttributePath(result, path)
	if err != nil {
		t.Fatalf("Failed to get %s: %v", path, err)
	}

	value, ok := v.(tftypes.Value)
	if !ok {
		t.Fatalf("%s is a %T, not a value", path, v)
	}

	return value
}

// namedForwardResultPort returns the local port of the forwarding at path.
func namedForwardResultPort(t *testing.T, result tftypes.Value, path *tftypes.AttributePath) int {
	t.Helper()

	var port *big.Float
	if err := namedForwardResultAt(t, result, path.WithAttributeName("local_port")).As(&port); err != nil || port == nil {
		t.Fatalf("no local port at %s: %v", path, err)
	}

	n, _ := port.Int64()

	return int(n)
}

func TestNamedForwardValidate(t *testing.T) {
	forwarding := func(attrs namedForwardAttrs) namedForwardAttrs {
		all := namedForwardAttrs{"remote_host": "db.server", "remote_port": 5432}
		for name, value := range attrs {
			all[name] = value
		}
		return all
	}
	invalidDelay := forwarding(namedForwardAttrs{"retry_delay": "soon"})
	unknownDelay := forwarding(namedForwardAttrs{"retry_delay": tftypes.UnknownValue})

	tests := map[string]struct {
		attrs namedForwardAttrs
		want  string
	}{
		"neither": {
			want: "At least one of local_port_forwardings or named_local_port_forwardings must be set",
		},
		"list only": {
			attrs: namedForwardAttrs{"local_port_forwardings": []any{forwarding(nil)}},
		},
		"map only": {
			attrs: namedForwardAttrs{"named_local_port_forwardings": namedForwardAttrs{"db": forwarding(nil)}},
		},
		"both": {
			attrs: namedForwardAttrs{
				"local_port_forwardings":       []any{forwarding(nil)},
				"named_local_port_forwardings": namedForwardAttrs{"db": forwarding(nil)},
			},
		},
		"empty list": {
			attrs: namedForwardAttrs{"local_port_forwardings": []any{}},
		},
		"empty map": {
			attrs: namedForwardAttrs{"named_local_port_forwardings": namedForwardAttrs{}},
		},
		"valid retry_delay in map": {
			attrs: namedForwardAttrs{"named_local_port_forwardings": namedForwardAttrs{"db": forwarding(namedForwardAttrs{"retry_delay": "5s"})}},
		},
		"invalid retry_delay in list": {
			attrs: namedForwardAttrs{"local_port_forwardings": []any{forwarding(nil), invalidDelay}},
			want:  "Invalid retry delay for local_port_forwardings[1]: ",
		},
		"invalid retry_delay in map": {
			attrs: namedForwardAttrs{"named_local_port_forwardings": namedForwardAttrs{"cache": forwarding(nil), "db": invalidDelay}},
			want:  `Invalid retry delay for named_local_port_forwardings["db"]: `,
		},
		"empty local_host": {
			attrs: namedForwardAttrs{"named_local_port_forwardings": namedForwardAttrs{"db": forwarding(namedForwardAttrs{"local_host": ""})}},
			want:  `Local host for named_local_port_forwardings["db"] must not be empty`,
		},
		"unknown local_host": {
			attrs: namedForwardAttrs{"named_local_port_forwardings": namedForwardAttrs{"db": forwarding(namedForwardAttrs{"local_host": tftypes.UnknownValue})}},
		},
		"unknown retry_delay in list": {
			attrs: namedForwardAttrs{"local_port_forwardings": []any{unknownDelay}},
		},
		"unknown retry_delay in map": {
			attrs: namedForwardAttrs{"named_local_port_forwardings": namedForwardAttrs{"db": unknownDelay}},
		},
		"unknown map": {
			attrs: namedForwardAttrs{"named_local_port_forwardings": tftypes.UnknownValue},
		},
		"null map entry": {
			attrs: namedForwardAttrs{"named_local_port_forwardings": namedForwardAttrs{"db": nil}},
			want:  `named_local_port_forwardings["db"] must be an object and not null`,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			// Validation doesn't connect.
			config := namedForwardConfig(t, &namedForwardServer{port: 22, privateKey: "key"}, test.attrs)

			resp, err := namedForwardProvider(t).ValidateEphemeralResourceConfig(context.Background(), &tfprotov6.ValidateEphemeralResourceConfigRequest{
				TypeName: namedForwardTypeName,
				Config:   config,
			})
			if err != nil {
				t.Fatalf("Failed to validate: %v", err)
			}

			namedForwardExpectError(t, resp.Diagnostics, test.want)
		})
	}
}

// TestNamedForwardValidate_UnknownEntry calls ValidateConfig directly, as the
// framework itself reports the required attributes of unknown entries as missing.
func TestNamedForwardValidate_UnknownEntry(t *testing.T) {
	r := &ConnectionEphemeralResource{}

	schemaResp := &ephemeral.SchemaResponse{}
	r.Schema(context.Background(), ephemeral.SchemaRequest{}, schemaResp)

	resp := &ephemeral.ValidateConfigResponse{}
	r.ValidateConfig(context.Background(), ephemeral.ValidateConfigRequest{Config: tfsdk.Config{
		Schema: schemaResp.Schema,
		Raw: namedForwardValue(t, namedForwardSchemaType(t), namedForwardAttrs{
			"auth":                         namedForwardAttrs{"private_key": "key"},
			"named_local_port_forwardings": namedForwardAttrs{"db": tftypes.UnknownValue},
		}),
	}}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", resp.Diagnostics)
	}
}

// TestNamedForwardOpen checks that list and map entries are forwarded to their
// own remote and report their own local port, until the connection is closed.
func TestNamedForwardOpen(t *testing.T) {
	srv := namedForwardStartServer(t)
	fixedPort := namedForwardFreePort(t)
	ports := map[string]int{}

	t.Run("open", func(t *testing.T) {
		result := namedForwardOpen(t, namedForwardConfig(t, srv, namedForwardAttrs{
			"local_port_forwardings": []any{
				namedForwardAttrs{"remote_host": "list.server", "remote_port": 1},
			},
			"named_local_port_forwardings": namedForwardAttrs{
				"db":    namedForwardAttrs{"remote_host": "db.server", "remote_port": 5432, "local_port": fixedPort},
				"cache": namedForwardAttrs{"remote_host": "cache.server", "remote_port": 6379},
			},
		}))

		named := tftypes.NewAttributePath().WithAttributeName("named_local_port_forwardings")
		ports["list.server:1"] = namedForwardResultPort(t, result, tftypes.NewAttributePath().WithAttributeName("local_port_forwardings").WithElementKeyInt(0))
		ports["db.server:5432"] = namedForwardResultPort(t, result, named.WithElementKeyString("db"))
		ports["cache.server:6379"] = namedForwardResultPort(t, result, named.WithElementKeyString("cache"))

		if got := ports["db.server:5432"]; got != fixedPort {
			t.Errorf("got local port %d, want %d", got, fixedPort)
		}

		for remote, port := range ports {
			namedForwardExpectRemote(t, port, remote)
		}
	})

	for _, port := range ports {
		namedForwardExpectClosed(t, port)
	}
	srv.expectDisconnected(t)
}

// TestNamedForwardOpen_Unset checks that the unset attribute stays null and that
// an empty one stays empty.
func TestNamedForwardOpen_Unset(t *testing.T) {
	srv := namedForwardStartServer(t)

	tests := map[string]struct {
		attrs namedForwardAttrs
		null  string
		empty string
	}{
		"empty list": {
			attrs: namedForwardAttrs{"local_port_forwardings": []any{}},
			null:  "named_local_port_forwardings",
			empty: "local_port_forwardings",
		},
		"empty map": {
			attrs: namedForwardAttrs{"named_local_port_forwardings": namedForwardAttrs{}},
			null:  "local_port_forwardings",
			empty: "named_local_port_forwardings",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			result := namedForwardOpen(t, namedForwardConfig(t, srv, test.attrs))

			if v := namedForwardResultAt(t, result, tftypes.NewAttributePath().WithAttributeName(test.null)); !v.IsNull() {
				t.Errorf("%s is %s, want null", test.null, v)
			}
			if v := namedForwardResultAt(t, result, tftypes.NewAttributePath().WithAttributeName(test.empty)); v.IsNull() {
				t.Errorf("%s is null, want empty", test.empty)
			}
		})
	}
}

// TestNamedForwardOpen_Failure checks that a failing entry is named in the error
// and that everything opened before it is closed again.
func TestNamedForwardOpen_Failure(t *testing.T) {
	tests := map[string]struct {
		attrs func(t *testing.T) namedForwardAttrs
		want  string
	}{
		"port in use": {
			attrs: func(t *testing.T) namedForwardAttrs {
				return namedForwardAttrs{"local_port": namedForwardPort(t, namedForwardListen(t))}
			},
			want: `Unable to create port forwarding for named_local_port_forwardings["db"]`,
		},
		// 192.0.2.1 is reserved for documentation, so it is never a local address.
		"unavailable local_host": {
			attrs: func(t *testing.T) namedForwardAttrs {
				return namedForwardAttrs{"local_host": "192.0.2.1"}
			},
			want: "listen tcp 192.0.2.1:",
		},
		"invalid retry_delay": {
			attrs: func(t *testing.T) namedForwardAttrs {
				return namedForwardAttrs{"retry_delay": "soon"}
			},
			want: `Invalid retry delay for named_local_port_forwardings["db"]`,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			srv := namedForwardStartServer(t)
			listPort, namedPort := namedForwardFreePort(t), namedForwardFreePort(t)

			failing := test.attrs(t)
			failing["remote_host"] = "db.server"
			failing["remote_port"] = 5432

			resp, err := namedForwardProvider(t).OpenEphemeralResource(context.Background(), &tfprotov6.OpenEphemeralResourceRequest{
				TypeName: namedForwardTypeName,
				Config: namedForwardConfig(t, srv, namedForwardAttrs{
					"local_port_forwardings": []any{
						namedForwardAttrs{"remote_host": "list.server", "remote_port": 1, "local_port": listPort},
					},
					"named_local_port_forwardings": namedForwardAttrs{
						"cache": namedForwardAttrs{"remote_host": "cache.server", "remote_port": 6379, "local_port": namedPort},
						"db":    failing,
					},
				}),
			})
			if err != nil {
				t.Fatalf("Failed to open: %v", err)
			}

			namedForwardExpectError(t, resp.Diagnostics, test.want)
			namedForwardExpectClosed(t, listPort)
			namedForwardExpectClosed(t, namedPort)
			srv.expectDisconnected(t)
		})
	}
}
