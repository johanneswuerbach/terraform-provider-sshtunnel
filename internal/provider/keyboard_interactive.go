package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"golang.org/x/crypto/ssh"
)

type ConnectionEphemeralResourceModelKeyboardInteractive struct {
	Prompt   types.String `tfsdk:"prompt"`
	Response types.String `tfsdk:"response"`
}

// validateAuth checks the auth attribute and returns its keyboard-interactive
// entries. Unknown values are accepted, as they can't be judged until they are
// resolved; entries that are unknown as a whole are not returned.
func validateAuth(ctx context.Context, auth ConnectionEphemeralResourceModelAuth) ([]ConnectionEphemeralResourceModelKeyboardInteractive, diag.Diagnostics) {
	var diags diag.Diagnostics

	authPath := path.Root("auth")
	elements := auth.KeyboardInteractive.Elements()

	if auth.PrivateKey.IsNull() && !auth.KeyboardInteractive.IsUnknown() && len(elements) == 0 {
		diags.AddAttributeError(authPath, "Authentication Error", "At least one of private_key or keyboard_interactive must be set.")
		return nil, diags
	}

	entries := make([]ConnectionEphemeralResourceModelKeyboardInteractive, 0, len(elements))
	for i, element := range elements {
		if element.IsUnknown() {
			continue
		}

		entryPath := authPath.AtName("keyboard_interactive").AtListIndex(i)

		object, ok := element.(types.Object)
		if !ok || object.IsNull() {
			diags.AddAttributeError(entryPath, "Keyboard Interactive Error", "Entry must be an object with a prompt and a response.")
			continue
		}

		var entry ConnectionEphemeralResourceModelKeyboardInteractive
		diags.Append(object.As(ctx, &entry, basetypes.ObjectAsOptions{})...)

		// An empty prompt is a substring of every question and would send the
		// response to whatever the server asks first.
		if !entry.Prompt.IsUnknown() && entry.Prompt.ValueString() == "" {
			diags.AddAttributeError(entryPath.AtName("prompt"), "Keyboard Interactive Error", "Prompt must not be empty.")
		}

		entries = append(entries, entry)
	}

	return entries, diags
}

// keyboardInteractiveChallenge answers each question with the response of the
// first entry whose prompt is contained in the question.
func keyboardInteractiveChallenge(entries []ConnectionEphemeralResourceModelKeyboardInteractive) ssh.KeyboardInteractiveChallenge {
	return func(_, _ string, questions []string, _ []bool) ([]string, error) {
		// Servers may send a challenge without questions, e.g. to only show an
		// instruction, which has to be acknowledged with zero answers.
		answers := make([]string, 0, len(questions))

		for _, question := range questions {
			answer, ok := keyboardInteractiveAnswer(entries, question)
			if !ok {
				return nil, fmt.Errorf("no keyboard_interactive prompt matches the server question %q", question)
			}
			answers = append(answers, answer)
		}

		return answers, nil
	}
}

func keyboardInteractiveAnswer(entries []ConnectionEphemeralResourceModelKeyboardInteractive, question string) (string, bool) {
	for _, entry := range entries {
		if strings.Contains(question, entry.Prompt.ValueString()) {
			return entry.Response.ValueString(), true
		}
	}

	return "", false
}
