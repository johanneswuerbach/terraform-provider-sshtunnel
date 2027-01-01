package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand"
	"net"
	"slices"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/johanneswuerbach/terraform-provider-sshtunnel/internal/portforward"
	"golang.org/x/crypto/ssh"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ ephemeral.EphemeralResource = &ConnectionEphemeralResource{}
var _ ephemeral.EphemeralResourceWithConfigure = &ConnectionEphemeralResource{}
var _ ephemeral.EphemeralResourceWithClose = &ConnectionEphemeralResource{}
var _ ephemeral.EphemeralResourceWithValidateConfig = &ConnectionEphemeralResource{}

func NewConnectionEphemeralResource() ephemeral.EphemeralResource {
	return &ConnectionEphemeralResource{}
}

// ConnectionEphemeralResource defines the resource implementation.
type ConnectionEphemeralResource struct {
	tunnelTracker *TunnelTracker
}

type ConnectionEphemeralResourceModelLocalPortForwarding struct {
	LocalHost     types.String `tfsdk:"local_host"`
	LocalPort     types.Int32  `tfsdk:"local_port"`
	RemoteHost    types.String `tfsdk:"remote_host"`
	RemotePort    types.Int32  `tfsdk:"remote_port"`
	RetryAttempts types.Int32  `tfsdk:"retry_attempts"`
	RetryDelay    types.String `tfsdk:"retry_delay"`
}

type ConnectionEphemeralResourceModelAuth struct {
	PrivateKey          types.String `tfsdk:"private_key"`
	KeyboardInteractive types.List   `tfsdk:"keyboard_interactive"`
}

// ConnectionEphemeralResourceModel describes the resource data model.
type ConnectionEphemeralResourceModel struct {
	Host                 types.String                                          `tfsdk:"host"`
	Port                 types.Int32                                           `tfsdk:"port"`
	User                 types.String                                          `tfsdk:"user"`
	Auth                 ConnectionEphemeralResourceModelAuth                  `tfsdk:"auth"`
	HostPublicKeys       types.List                                            `tfsdk:"host_public_keys"`
	LocalPortForwardings []ConnectionEphemeralResourceModelLocalPortForwarding `tfsdk:"local_port_forwardings"`

	// NamedLocalPortForwardings holds ConnectionEphemeralResourceModelLocalPortForwarding
	// objects. It is a types.Map as a Go map can't represent unknown values.
	NamedLocalPortForwardings types.Map `tfsdk:"named_local_port_forwardings"`
}

const (
	connectionPrivateDataKey = "connection"
)

type ConnectionPrivateData struct {
	ID string
}

func (r *ConnectionEphemeralResource) Metadata(ctx context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_connection"
}

func (r *ConnectionEphemeralResource) Schema(ctx context.Context, req ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		// This description is used by the documentation generator and the language server.
		MarkdownDescription: "The SSH Tunnel connection resource allows creating ephemeral SSH tunnels. The tunnel is opened separately during plan and apply, and closed once it is no longer needed.",

		Attributes: map[string]schema.Attribute{
			"host": schema.StringAttribute{
				MarkdownDescription: "Host name or IP address of the SSH server",
				Required:            true,
			},
			"port": schema.Int32Attribute{
				MarkdownDescription: "Port of the SSH server",
				Required:            true,
			},
			"user": schema.StringAttribute{
				MarkdownDescription: "User to connect as",
				Required:            true,
				Sensitive:           true,
			},
			"auth": schema.SingleNestedAttribute{
				MarkdownDescription: "Authentication details",
				Attributes: map[string]schema.Attribute{
					"private_key": schema.StringAttribute{
						MarkdownDescription: "Content of the private key to use for authentication, e.g. read using `file()`. Keys protected by a passphrase are not supported. At least one of `private_key` or `keyboard_interactive` must be set",
						Optional:            true,
					},
					"keyboard_interactive": schema.ListNestedAttribute{
						MarkdownDescription: "Responses to keyboard-interactive questions of the server, e.g. for passwords or MFA tokens. " +
							"Tried after `private_key` if both are set. " +
							"The tunnel is opened separately during plan and apply, so a one-time token needs to be fresh for each",
						NestedObject: schema.NestedAttributeObject{
							Attributes: map[string]schema.Attribute{
								"prompt": schema.StringAttribute{
									MarkdownDescription: "Case-sensitive text contained in the question to respond to, the first matching entry is used",
									Required:            true,
								},
								"response": schema.StringAttribute{
									MarkdownDescription: "Response to send",
									Required:            true,
									Sensitive:           true,
								},
							},
						},
						Optional: true,
					},
				},
				Required:  true,
				Sensitive: true,
			},
			"host_public_keys": schema.ListAttribute{
				MarkdownDescription: "Public keys accepted as the server's host key, in `authorized_keys` format (e.g. `ssh-ed25519 AAAA...`). " +
					"These are the contents of the `/etc/ssh/ssh_host_*_key.pub` files on the server, or the output of `ssh-keyscan` without the leading host name. " +
					"The connection is refused unless the server presents one of these keys. To rotate a key, list the old and the new key of the same type. " +
					"**If not set, the server's host key is not verified**, which leaves the connection open to man-in-the-middle attacks, so setting this is recommended.",
				ElementType: types.StringType,
				Optional:    true,
			},
			"local_port_forwardings": schema.ListNestedAttribute{
				MarkdownDescription: "Local port forwardings. Can be combined with `named_local_port_forwardings`, at least one of the two is required",
				NestedObject:        localPortForwardingNestedObject(),
				Optional:            true,
			},
			"named_local_port_forwardings": schema.MapNestedAttribute{
				MarkdownDescription: "Local port forwardings by name, which allows referencing a forwarding by its name instead of its position. Can be combined with `local_port_forwardings`, at least one of the two is required",
				NestedObject:        localPortForwardingNestedObject(),
				Optional:            true,
			},
		},
	}
}

// localPortForwardingNestedObject is shared by local_port_forwardings and
// named_local_port_forwardings so both accept the same attributes.
func localPortForwardingNestedObject() schema.NestedAttributeObject {
	return schema.NestedAttributeObject{
		Attributes: map[string]schema.Attribute{
			"local_host": schema.StringAttribute{
				MarkdownDescription: "Local address to listen on. Defaults to `127.0.0.1`, which only allows connections from the machine running Terraform. " +
					"Use `0.0.0.0` to listen on all network interfaces, e.g. to use the tunnel from a container. Anyone who can reach the address can use the tunnel",
				Optional: true,
			},
			"local_port": schema.Int32Attribute{
				MarkdownDescription: "Local port to listen on. A random free port is used and returned if not set",
				Optional:            true,
				Computed:            true,
			},
			"remote_host": schema.StringAttribute{
				MarkdownDescription: "Host to forward to, as seen from the SSH server",
				Required:            true,
			},
			"remote_port": schema.Int32Attribute{
				MarkdownDescription: "Port to forward to",
				Required:            true,
			},
			"retry_attempts": schema.Int32Attribute{
				MarkdownDescription: "Number of additional attempts to connect to the remote host if the first one fails. Defaults to `0`",
				Optional:            true,
			},
			"retry_delay": schema.StringAttribute{
				MarkdownDescription: "Delay between attempts as a [Go duration](https://pkg.go.dev/time#ParseDuration), e.g. `5s`. Defaults to no delay",
				Optional:            true,
			},
		},
	}
}

func (r *ConnectionEphemeralResource) Configure(ctx context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
	// Always perform a nil check when handling ProviderData because Terraform
	// sets that data after it calls the ConfigureProvider RPC.
	if req.ProviderData == nil {
		return
	}

	configData, ok := req.ProviderData.(*ProviderConfigData)

	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Ephemeral Resource Configure Type",
			fmt.Sprintf("Expected *ProviderConfigData, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)

		return
	}

	r.tunnelTracker = configData.Tracker
}

func (r *ConnectionEphemeralResource) ValidateConfig(ctx context.Context, req ephemeral.ValidateConfigRequest, resp *ephemeral.ValidateConfigResponse) {
	var data ConnectionEphemeralResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if !data.HostPublicKeys.IsNull() {
		// Unknown values are fine here, they are resolved before the resource is opened.
		_, _, diags := parseHostPublicKeys(data.HostPublicKeys)
		resp.Diagnostics.Append(diags...)
	}

	_, diags := validateAuth(ctx, data.Auth)
	resp.Diagnostics.Append(diags...)

	if data.LocalPortForwardings == nil && data.NamedLocalPortForwardings.IsNull() {
		resp.Diagnostics.AddError("Missing Local Port Forwardings", "At least one of local_port_forwardings or named_local_port_forwardings must be set")
		return
	}

	for i, localPortForwarding := range data.LocalPortForwardings {
		resp.Diagnostics.Append(validateLocalPortForwarding(path.Root("local_port_forwardings").AtListIndex(i), localPortForwarding)...)
	}

	named, diags := namedLocalPortForwardings(ctx, data.NamedLocalPortForwardings)
	resp.Diagnostics.Append(diags...)

	for _, name := range slices.Sorted(maps.Keys(named)) {
		resp.Diagnostics.Append(validateLocalPortForwarding(path.Root("named_local_port_forwardings").AtMapKey(name), named[name])...)
	}
}

func validateLocalPortForwarding(p path.Path, localPortForwarding ConnectionEphemeralResourceModelLocalPortForwarding) diag.Diagnostics {
	diags := diag.Diagnostics{}

	if localHost := localPortForwarding.LocalHost; !localHost.IsNull() && !localHost.IsUnknown() && localHost.ValueString() == "" {
		diags.AddAttributeError(p.AtName("local_host"), "Local Port Forwarding Error", fmt.Sprintf("Local host for %s must not be empty", p))
	}

	if localPortForwarding.RetryDelay.IsNull() || localPortForwarding.RetryDelay.IsUnknown() {
		return diags
	}

	if _, err := time.ParseDuration(localPortForwarding.RetryDelay.ValueString()); err != nil {
		diags.AddAttributeError(p.AtName("retry_delay"), "Local Port Forwarding Error", fmt.Sprintf("Invalid retry delay for %s: %s", p, err))
	}

	return diags
}

// namedLocalPortForwardings decodes the named_local_port_forwardings attribute.
// Unknown entries, which only occur during validation, are left out.
func namedLocalPortForwardings(ctx context.Context, m types.Map) (map[string]ConnectionEphemeralResourceModelLocalPortForwarding, diag.Diagnostics) {
	diags := diag.Diagnostics{}
	named := make(map[string]ConnectionEphemeralResourceModelLocalPortForwarding, len(m.Elements()))

	for name, element := range m.Elements() {
		if element.IsUnknown() {
			continue
		}

		p := path.Root("named_local_port_forwardings").AtMapKey(name)

		object, ok := element.(types.Object)
		if !ok || object.IsNull() {
			diags.AddAttributeError(p, "Local Port Forwarding Error", fmt.Sprintf("%s must be an object and not null", p))
			continue
		}

		var localPortForwarding ConnectionEphemeralResourceModelLocalPortForwarding
		diags.Append(object.As(ctx, &localPortForwarding, basetypes.ObjectAsOptions{})...)
		named[name] = localPortForwarding
	}

	return named, diags
}

func (r *ConnectionEphemeralResource) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var data ConnectionEphemeralResourceModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	hostKeyCallback, hostKeyAlgorithms, diags := hostKeyVerification(data.HostPublicKeys)
	resp.Diagnostics.Append(diags...)

	named, diags := namedLocalPortForwardings(ctx, data.NamedLocalPortForwardings)
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}

	id := randSeq(8)
	tunnelInfo := &TunnelInfo{}

	b, err := json.Marshal(&ConnectionPrivateData{ID: id})
	if err != nil {
		resp.Diagnostics.AddError("Private Data Error", fmt.Sprintf("Unable to marshal private data, got error: %s", err))
		return
	}
	resp.Private.SetKey(ctx, connectionPrivateDataKey, b)
	r.tunnelTracker.Add(id, tunnelInfo)

	// Setup SSH connection

	keyboardInteractive, diags := validateAuth(ctx, data.Auth)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	var authMethods []ssh.AuthMethod

	if !data.Auth.PrivateKey.IsNull() {
		signer, err := ssh.ParsePrivateKey([]byte(data.Auth.PrivateKey.ValueString()))
		if err != nil {
			resp.Diagnostics.AddError("Private Key Error", fmt.Sprintf("Unable to parse private key, got error: %s", err))
			return
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}

	if len(keyboardInteractive) > 0 {
		authMethods = append(authMethods, ssh.KeyboardInteractive(keyboardInteractiveChallenge(keyboardInteractive)))
	}

	conn, err := ssh.Dial("tcp", hostAddr(data.Host, data.Port), &ssh.ClientConfig{
		User:              data.User.ValueString(),
		Auth:              authMethods,
		HostKeyCallback:   hostKeyCallback,
		HostKeyAlgorithms: hostKeyAlgorithms,
	})
	if err != nil {
		resp.Diagnostics.AddError("Connection Error", fmt.Sprintf("Unable to connect to host %s, got error: %s", data.Host.ValueString(), err))
		return
	}

	tunnelInfo.conn = conn

	// Setup local port forwardings

	resp.Diagnostics.Append(openLocalPortForwardings(ctx, tunnelInfo, &data, named)...)

	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.Result.Set(ctx, data)...)
	}

	// Terraform doesn't call Close if Open failed.
	if resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(r.closeByConnectionID(id)...)
	}
}

// openLocalPortForwardings opens all port forwardings and stores the local ports
// in data. It stops at the first failure, leaving the cleanup to the caller.
func openLocalPortForwardings(ctx context.Context, tunnelInfo *TunnelInfo, data *ConnectionEphemeralResourceModel, named map[string]ConnectionEphemeralResourceModelLocalPortForwarding) diag.Diagnostics {
	diags := diag.Diagnostics{}

	for i := range data.LocalPortForwardings {
		diags.Append(openLocalPortForwarding(ctx, tunnelInfo, path.Root("local_port_forwardings").AtListIndex(i), &data.LocalPortForwardings[i])...)
		if diags.HasError() {
			return diags
		}
	}

	if data.NamedLocalPortForwardings.IsNull() {
		return diags
	}

	for _, name := range slices.Sorted(maps.Keys(named)) {
		localPortForwarding := named[name]
		diags.Append(openLocalPortForwarding(ctx, tunnelInfo, path.Root("named_local_port_forwardings").AtMapKey(name), &localPortForwarding)...)
		if diags.HasError() {
			return diags
		}
		named[name] = localPortForwarding
	}

	result, d := types.MapValueFrom(ctx, data.NamedLocalPortForwardings.ElementType(ctx), named)
	diags.Append(d...)
	data.NamedLocalPortForwardings = result

	return diags
}

// openLocalPortForwarding opens a single port forwarding, tracks its listener in
// tunnelInfo and sets the local port it is listening on.
func openLocalPortForwarding(ctx context.Context, tunnelInfo *TunnelInfo, p path.Path, localPortForwarding *ConnectionEphemeralResourceModelLocalPortForwarding) diag.Diagnostics {
	diags := diag.Diagnostics{}

	conf := &portforward.Config{
		LocalHost:  localPortForwarding.LocalHost.ValueString(),
		LocalPort:  localPortForwarding.LocalPort.ValueInt32Pointer(),
		RemoteAddr: hostAddr(localPortForwarding.RemoteHost, localPortForwarding.RemotePort),
	}

	if !localPortForwarding.RetryDelay.IsNull() {
		retryDelay, err := time.ParseDuration(localPortForwarding.RetryDelay.ValueString())
		if err != nil {
			diags.AddAttributeError(p.AtName("retry_delay"), "Local Port Forwarding Error", fmt.Sprintf("Invalid retry delay for %s: %s", p, err))
			return diags
		}
		conf.RetryDelay = retryDelay
	}

	if !localPortForwarding.RetryAttempts.IsNull() {
		conf.RetryAttempts = localPortForwarding.RetryAttempts.ValueInt32()
	}

	listener, err := portforward.New(ctx, tunnelInfo.conn, conf)
	if err != nil {
		diags.AddAttributeError(p, "Port Forwarding Error", fmt.Sprintf("Unable to create port forwarding for %s, got error: %s", p, err))
		return diags
	}
	tunnelInfo.listeners = append(tunnelInfo.listeners, listener)

	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		diags.AddAttributeError(p, "Port Forwarding Error", fmt.Sprintf("Listener address for %s is not a TCP address", p))
		return diags
	}

	tflog.Info(ctx, "Port forwarding created", map[string]interface{}{
		"forwarding": p.String(),
		"local_port": tcpAddr.Port,
	})

	localPortForwarding.LocalPort = basetypes.NewInt32Value(int32(tcpAddr.Port))

	return diags
}

func (r *ConnectionEphemeralResource) closeByConnectionID(id string) diag.Diagnostics {
	diags := diag.Diagnostics{}

	tunnelInfo := r.tunnelTracker.Get(id)
	if tunnelInfo == nil {
		return diags
	}

	for _, listener := range tunnelInfo.listeners {
		if err := listener.Close(); err != nil {
			diags.AddError("Failed to close listener", fmt.Sprintf("Failed to close listener: %v", err))
		}
	}

	if tunnelInfo.conn != nil {
		if err := tunnelInfo.conn.Close(); err != nil {
			diags.AddError("Failed to close connection", fmt.Sprintf("Failed to close connection: %v", err))
		}
	}

	r.tunnelTracker.Remove(id)

	return diags
}

func hostAddr(host basetypes.StringValue, port basetypes.Int32Value) string {
	return fmt.Sprintf("%s:%d", host.ValueString(), port.ValueInt32())
}

func (r *ConnectionEphemeralResource) Close(ctx context.Context, req ephemeral.CloseRequest, resp *ephemeral.CloseResponse) {
	b, diags := req.Private.GetKey(ctx, connectionPrivateDataKey)
	if diags.HasError() {
		resp.Diagnostics.Append(diags...)
		return
	}

	var privateData ConnectionPrivateData
	if err := json.Unmarshal(b, &privateData); err != nil {
		resp.Diagnostics.AddError("Private Data Error", fmt.Sprintf("Unable to unmarshal private data, got error: %s", err))
		return
	}

	resp.Diagnostics.Append(r.closeByConnectionID(privateData.ID)...)
}

var letters = []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")

func randSeq(n int) string {
	b := make([]rune, n)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}
