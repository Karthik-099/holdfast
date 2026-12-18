package provider

import (
	"context"
	"errors"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type connectorResource struct{ base }

func newConnectorResource() resource.Resource { return &connectorResource{} }

type connectorModel struct {
	ID              types.String      `tfsdk:"id"`
	Kind            types.String      `tfsdk:"kind"`
	Name            types.String      `tfsdk:"name"`
	Config          map[string]string `tfsdk:"config"`
	SensitiveConfig map[string]string `tfsdk:"sensitive_config"`
	MinSeverity     types.String      `tfsdk:"min_severity"`
	Enabled         types.Bool        `tfsdk:"enabled"`
}

// apiConnector is an element of GET /api/v1/connectors.
type apiConnector struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Name        string            `json:"name"`
	Config      map[string]string `json:"config"`
	SecretKeys  []string          `json:"secret_keys"`
	MinSeverity string            `json:"min_severity"`
	Enabled     bool              `json:"enabled"`
}

func (r *connectorResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_connector"
}

func (r *connectorResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A delivery connector (Jira, Slack, PagerDuty, SIEM, ...; see GET /api/v1/connectors/kinds). Needs the admin role.",
		Attributes: map[string]schema.Attribute{
			"id":   idAttr(),
			"kind": replaceReq("Connector kind, e.g. `slack`, `jira`, `pagerduty`."),
			"name": schema.StringAttribute{Required: true, Description: "Unique connector name."},
			"config": schema.MapAttribute{ElementType: types.StringType, Optional: true, Computed: true, Default: mapdefault.StaticValue(emptyMap),
				Description: "Non-secret settings for the kind."},
			"sensitive_config": schema.MapAttribute{ElementType: types.StringType, Optional: true, Sensitive: true,
				Description: "Secret settings (tokens, webhook URLs). Sealed by the server and never read back."},
			"min_severity": schema.StringAttribute{Optional: true, Computed: true, Description: "critical, high, medium or low. Server default: critical for paging kinds, high otherwise.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"enabled": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true)},
		},
	}
}

func (r *connectorResource) read(ctx context.Context, m *connectorModel) error {
	c, err := findByID(ctx, r.c, "/api/v1/connectors", m.ID.ValueString(), func(c *apiConnector) string { return c.ID })
	if err != nil {
		return err
	}
	m.Kind, m.Name, m.MinSeverity, m.Enabled = types.StringValue(c.Kind), types.StringValue(c.Name), types.StringValue(c.MinSeverity), types.BoolValue(c.Enabled)
	m.Config = readConfig(c.Config, c.SecretKeys, m.Config, m.SensitiveConfig)
	return nil
}

func (m *connectorModel) body(prior ...map[string]string) map[string]any {
	b := map[string]any{"kind": m.Kind.ValueString(), "name": m.Name.ValueString(), "enabled": m.Enabled.ValueBool(),
		"config": sendConfig(m.Config, m.SensitiveConfig, prior...)}
	if !m.MinSeverity.IsNull() && !m.MinSeverity.IsUnknown() {
		b["min_severity"] = m.MinSeverity.ValueString()
	}
	return b
}

func (r *connectorResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m connectorModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := r.c.do(ctx, http.MethodPost, "/api/v1/connectors", m.body(), &out); err != nil {
		resp.Diagnostics.AddError("Creating Holdfast connector", err.Error())
		return
	}
	m.ID = types.StringValue(out.ID)
	if err := r.read(ctx, &m); err != nil {
		resp.Diagnostics.AddError("Reading Holdfast connector", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *connectorResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m connectorModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	err := r.read(ctx, &m)
	if errors.Is(err, errNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading Holdfast connector", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *connectorResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m, st connectorModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.do(ctx, http.MethodPatch, "/api/v1/connectors/"+esc(st.ID.ValueString()), m.body(st.Config, st.SensitiveConfig), nil); err != nil {
		resp.Diagnostics.AddError("Updating Holdfast connector", err.Error())
		return
	}
	if err := r.read(ctx, &m); err != nil {
		resp.Diagnostics.AddError("Reading Holdfast connector", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *connectorResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m connectorModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.do(ctx, http.MethodDelete, "/api/v1/connectors/"+esc(m.ID.ValueString()), nil, nil); err != nil && !errors.Is(err, errNotFound) {
		resp.Diagnostics.AddError("Deleting Holdfast connector", err.Error())
	}
}
