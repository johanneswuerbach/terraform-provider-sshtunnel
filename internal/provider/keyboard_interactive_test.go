package provider

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func kiEntry(prompt, response string) ConnectionEphemeralResourceModelKeyboardInteractive {
	return ConnectionEphemeralResourceModelKeyboardInteractive{
		Prompt:   types.StringValue(prompt),
		Response: types.StringValue(response),
	}
}

func TestKeyboardInteractiveChallenge(t *testing.T) {
	tests := map[string]struct {
		entries   []ConnectionEphemeralResourceModelKeyboardInteractive
		questions []string
		want      []string
		wantErr   string
	}{
		"substring match": {
			entries:   []ConnectionEphemeralResourceModelKeyboardInteractive{kiEntry("Token:", "s3cret")},
			questions: []string{"(jump@host) Token: "},
			want:      []string{"s3cret"},
		},
		"answers follow question order": {
			entries:   []ConnectionEphemeralResourceModelKeyboardInteractive{kiEntry("Password:", "s3cret-pw"), kiEntry("Token:", "s3cret")},
			questions: []string{"Token: ", "Password: "},
			want:      []string{"s3cret", "s3cret-pw"},
		},
		"first match wins": {
			entries:   []ConnectionEphemeralResourceModelKeyboardInteractive{kiEntry("Token", "first"), kiEntry("Token:", "second")},
			questions: []string{"Token: "},
			want:      []string{"first"},
		},
		"no questions": {
			entries: []ConnectionEphemeralResourceModelKeyboardInteractive{kiEntry("Token:", "s3cret")},
			want:    []string{},
		},
		"case mismatch": {
			entries:   []ConnectionEphemeralResourceModelKeyboardInteractive{kiEntry("token:", "s3cret")},
			questions: []string{"Token: "},
			wantErr:   `"Token: "`,
		},
		"one of two questions unmatched": {
			entries:   []ConnectionEphemeralResourceModelKeyboardInteractive{kiEntry("Password:", "s3cret")},
			questions: []string{"Password: ", "Token: "},
			wantErr:   `"Token: "`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := keyboardInteractiveChallenge(tt.entries)("", "", tt.questions, make([]bool, len(tt.questions)))

			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("expected an error, got answers %q", got)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("expected error to contain %s, got: %s", tt.wantErr, err)
				}
				if strings.Contains(err.Error(), "s3cret") {
					t.Errorf("error leaks a response: %s", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("expected answers %q, got %q", tt.want, got)
			}
		})
	}
}

var (
	kiEntryType = tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"prompt":   tftypes.String,
		"response": tftypes.String,
	}}
	kiListType = tftypes.List{ElementType: kiEntryType}
)

func kiEntryValue(prompt, response any) tftypes.Value {
	return tftypes.NewValue(kiEntryType, map[string]tftypes.Value{
		"prompt":   tftypes.NewValue(tftypes.String, prompt),
		"response": tftypes.NewValue(tftypes.String, response),
	})
}

// kiValidateConfig runs ValidateConfig with the given auth values, no port
// forwardings and all other attributes unset.
func kiValidateConfig(t *testing.T, privateKey, keyboardInteractive any) ephemeral.ValidateConfigResponse {
	t.Helper()

	ctx := context.Background()
	r := &ConnectionEphemeralResource{}

	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

	configType, ok := schemaResp.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("expected the schema to be an object")
	}

	values := make(map[string]tftypes.Value, len(configType.AttributeTypes))
	for name, attributeType := range configType.AttributeTypes {
		values[name] = tftypes.NewValue(attributeType, nil)
	}
	values["auth"] = tftypes.NewValue(configType.AttributeTypes["auth"], map[string]tftypes.Value{
		"private_key":          tftypes.NewValue(tftypes.String, privateKey),
		"keyboard_interactive": tftypes.NewValue(kiListType, keyboardInteractive),
	})

	values["local_port_forwardings"] = tftypes.NewValue(configType.AttributeTypes["local_port_forwardings"], []tftypes.Value{})

	var resp ephemeral.ValidateConfigResponse
	r.ValidateConfig(ctx, ephemeral.ValidateConfigRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: tftypes.NewValue(configType, values)},
	}, &resp)

	return resp
}

func TestKeyboardInteractiveValidateConfig(t *testing.T) {
	unknown := tftypes.UnknownValue

	tests := map[string]struct {
		privateKey          any
		keyboardInteractive any
		wantErr             string
	}{
		"private key only": {
			privateKey: "key",
		},
		"keyboard interactive only": {
			keyboardInteractive: []tftypes.Value{kiEntryValue("Token:", "s3cret")},
		},
		"both": {
			privateKey:          "key",
			keyboardInteractive: []tftypes.Value{kiEntryValue("Token:", "s3cret")},
		},
		"private key and empty list": {
			privateKey:          "key",
			keyboardInteractive: []tftypes.Value{},
		},
		"neither": {
			wantErr: "At least one of",
		},
		"empty list only": {
			keyboardInteractive: []tftypes.Value{},
			wantErr:             "At least one of",
		},
		"empty prompt": {
			keyboardInteractive: []tftypes.Value{kiEntryValue("", "s3cret")},
			wantErr:             "Prompt must not be empty",
		},
		"null entry": {
			keyboardInteractive: []tftypes.Value{tftypes.NewValue(kiEntryType, nil)},
			wantErr:             "Entry must be an object",
		},
		"empty prompt after unknown entry": {
			keyboardInteractive: []tftypes.Value{tftypes.NewValue(kiEntryType, unknown), kiEntryValue("", "s3cret")},
			wantErr:             "Prompt must not be empty",
		},
		"unknown private key": {
			privateKey: unknown,
		},
		"unknown list": {
			keyboardInteractive: unknown,
		},
		"unknown entry": {
			keyboardInteractive: []tftypes.Value{tftypes.NewValue(kiEntryType, unknown)},
		},
		"unknown prompt": {
			keyboardInteractive: []tftypes.Value{kiEntryValue(unknown, "s3cret")},
		},
		"unknown response": {
			keyboardInteractive: []tftypes.Value{kiEntryValue("Token:", unknown)},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			diags := kiValidateConfig(t, tt.privateKey, tt.keyboardInteractive).Diagnostics

			if tt.wantErr == "" {
				if diags.HasError() {
					t.Fatalf("unexpected error: %v", diags)
				}
				return
			}

			if diags.ErrorsCount() != 1 {
				t.Fatalf("expected one error, got: %v", diags)
			}
			detail := diags.Errors()[0].Detail()
			if !strings.Contains(detail, tt.wantErr) {
				t.Errorf("expected error to contain %q, got: %s", tt.wantErr, detail)
			}
			if strings.Contains(detail, "s3cret") {
				t.Errorf("error leaks a response: %s", detail)
			}
		})
	}
}
