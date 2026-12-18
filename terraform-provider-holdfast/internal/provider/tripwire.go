package provider

import (
	"context"
	"errors"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type tripwireResource struct{ base }

func newTripwireResource() resource.Resource { return &tripwireResource{} }

type tripwireModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Kind        types.String `tfsdk:"kind"`
	Placement   types.String `tfsdk:"placement"`
	Enabled     types.Bool   `tfsdk:"enabled"`
	URL         types.String `tfsdk:"url"`
	Plant       types.String `tfsdk:"plant"`
	GuardDecoys types.String `tfsdk:"guard_decoys"`
}

// apiTripwire is the POST /api/v1/tripwires response and an element of GET /api/v1/tripwires.
type apiTripwire struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Kind      string            `json:"kind"`
	Placement string            `json:"placement"`
	Enabled   bool              `json:"enabled"`
	Artifacts map[string]string `json:"artifacts"`
}

func (r *tripwireResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_tripwire"
}

func computedSecret(desc string) schema.StringAttribute {
	return schema.StringAttribute{Computed: true, Sensitive: true, Description: desc,
		PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}}
}

func (r *tripwireResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A decoy (canary) planted where only an attacker or a turned agent would use it. Any use alerts every enabled notifier.",
		Attributes: map[string]schema.Attribute{
			"id":           idAttr(),
			"name":         replaceReq("Tripwire name."),
			"kind":         replaceReq("url, api, document or mcp."),
			"placement":    optString("", "Where you planted it, for the responder."),
			"enabled":      schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true)},
			"url":          computedSecret("Catch URL. Holding it is enough to trip the wire, so treat it as a secret."),
			"plant":        computedSecret("Ready-to-plant decoy text for the kind (runbook line, .env lines, markdown doc or MCP config)."),
			"guard_decoys": computedSecret("Lines for `holdfast guard --tripwires FILE`."),
		},
	}
}

func (m *tripwireModel) refresh(t *apiTripwire) {
	m.ID, m.Name, m.Kind = types.StringValue(t.ID), types.StringValue(t.Name), types.StringValue(t.Kind)
	m.Placement, m.Enabled = types.StringValue(t.Placement), types.BoolValue(t.Enabled)
	m.URL, m.Plant, m.GuardDecoys = types.StringValue(t.Artifacts["url"]), types.StringValue(t.Artifacts["plant"]), types.StringValue(t.Artifacts["guard_decoys"])
}

func (r *tripwireResource) patch(ctx context.Context, m *tripwireModel) error {
	return r.c.do(ctx, http.MethodPatch, "/api/v1/tripwires/"+esc(m.ID.ValueString()),
		map[string]any{"enabled": m.Enabled.ValueBool(), "placement": m.Placement.ValueString()}, nil)
}

func (r *tripwireResource) read(ctx context.Context, m *tripwireModel) error {
	t, err := findByID(ctx, r.c, "/api/v1/tripwires", m.ID.ValueString(), func(t *apiTripwire) string { return t.ID })
	if err == nil {
		m.refresh(t)
	}
	return err
}

func (r *tripwireResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m tripwireModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	var t apiTripwire
	body := map[string]string{"name": m.Name.ValueString(), "kind": m.Kind.ValueString(), "placement": m.Placement.ValueString()}
	if err := r.c.do(ctx, http.MethodPost, "/api/v1/tripwires", body, &t); err != nil {
		resp.Diagnostics.AddError("Creating Holdfast tripwire", err.Error())
		return
	}
	enabled := m.Enabled.ValueBool()
	m.refresh(&t)
	if !enabled { // created enabled; the API toggles it separately
		m.Enabled = types.BoolValue(false)
		if err := r.patch(ctx, &m); err != nil {
			resp.Diagnostics.AddError("Disabling Holdfast tripwire", err.Error())
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *tripwireResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m tripwireModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	err := r.read(ctx, &m)
	if errors.Is(err, errNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading Holdfast tripwire", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *tripwireResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m tripwireModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	if err := r.patch(ctx, &m); err != nil {
		resp.Diagnostics.AddError("Updating Holdfast tripwire", err.Error())
		return
	}
	if err := r.read(ctx, &m); err != nil {
		resp.Diagnostics.AddError("Reading Holdfast tripwire", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *tripwireResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m tripwireModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.do(ctx, http.MethodDelete, "/api/v1/tripwires/"+esc(m.ID.ValueString()), nil, nil); err != nil && !errors.Is(err, errNotFound) {
		resp.Diagnostics.AddError("Deleting Holdfast tripwire", err.Error())
	}
}
