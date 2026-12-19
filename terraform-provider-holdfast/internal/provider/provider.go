// Package provider implements the Holdfast Terraform provider on the Terraform Plugin Framework.
package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type holdfastProvider struct{ version string }

// New returns the provider factory providerserver.Serve expects.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &holdfastProvider{version: version} }
}

type providerModel struct {
	ServerURL types.String `tfsdk:"server_url"`
	Token     types.String `tfsdk:"token"`
}

func (p *holdfastProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "holdfast"
	resp.Version = p.version
}

func (p *holdfastProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manage a self-hosted Holdfast control plane: live agents, schedules, tripwires, connectors and notifiers, and gate deploys on an agent's verdict.",
		Attributes: map[string]schema.Attribute{
			"server_url": schema.StringAttribute{Optional: true, Description: "Control plane URL, e.g. https://holdfast.example.com. Defaults to $HOLDFAST_URL."},
			"token":      schema.StringAttribute{Optional: true, Sensitive: true, Description: "API token (Settings → API tokens). Defaults to $HOLDFAST_TOKEN."},
		},
	}
}

func (p *holdfastProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	u, tok := os.Getenv("HOLDFAST_URL"), os.Getenv("HOLDFAST_TOKEN")
	if !m.ServerURL.IsNull() && !m.ServerURL.IsUnknown() {
		u = m.ServerURL.ValueString()
	}
	if !m.Token.IsNull() && !m.Token.IsUnknown() {
		tok = m.Token.ValueString()
	}
	if u == "" {
		resp.Diagnostics.AddAttributeError(path.Root("server_url"), "Missing Holdfast server URL", "Set server_url or the HOLDFAST_URL environment variable.")
	}
	if tok == "" {
		resp.Diagnostics.AddAttributeError(path.Root("token"), "Missing Holdfast API token", "Set token or the HOLDFAST_TOKEN environment variable.")
	}
	if resp.Diagnostics.HasError() {
		return
	}
	c := newClient(u, tok)
	resp.ResourceData, resp.DataSourceData = c, c
}

func (p *holdfastProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{newAgentResource, newScheduleResource, newTripwireResource, newConnectorResource, newNotifierResource, newCanaryResource, newCanaryPlacementResource}
}

func (p *holdfastProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{newScenariosDataSource, newGateDataSource}
}

// base carries the API client into every resource and data source.
type base struct{ c *client }

func (b *base) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData != nil {
		b.c = req.ProviderData.(*client)
	}
}

func (b *base) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

type dsBase struct{ c *client }

func (b *dsBase) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData != nil {
		b.c = req.ProviderData.(*client)
	}
}
