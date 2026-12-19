package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type canaryResource struct{ base }

func newCanaryResource() resource.Resource { return &canaryResource{} }

type canaryModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Kind        types.String `tfsdk:"kind"`
	RotateEvery types.String `tfsdk:"rotate_every"`
	ExpiresAt   types.String `tfsdk:"expires_at"`
	Enabled     types.Bool   `tfsdk:"enabled"`
	Hint        types.String `tfsdk:"hint"`
	Version     types.Int64  `tfsdk:"version"`
	Value       types.String `tfsdk:"value"`
	Plant       types.String `tfsdk:"plant"`
}

// apiCanary is an element of GET /api/v1/canaries; the POST response also carries value and plant, once.
type apiCanary struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Kind        string          `json:"kind"`
	Hint        string          `json:"hint"`
	Enabled     bool            `json:"enabled"`
	Version     int64           `json:"version"`
	RotateEvery string          `json:"rotate_every"`
	ExpiresAt   *string         `json:"expires_at"`
	Value       string          `json:"value"`
	Plant       json.RawMessage `json:"plant"`
}

func (r *canaryResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_canary"
}

func (r *canaryResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A canary credential: a fake secret (cloud key, API key, DB password, ...) to plant in a real secret store with " +
			"holdfast_canary_placement. Any use of it is an incident. The server returns `value` and `plant` only when the canary " +
			"is created, so Terraform keeps them in state (protect your state) and they are empty after an import.",
		Attributes: map[string]schema.Attribute{
			"id":           idAttr(),
			"name":         replaceReq("Canary name, unique per control plane."),
			"kind":         replaceReq("Credential kind, e.g. aws_key, api_key, db_password, gcp_service_account."),
			"rotate_every": optString("", "Server-side rotation period, e.g. 30d or 12h. Empty: never. Placements get the new value; `value` keeps the one minted at creation."),
			"expires_at":   schema.StringAttribute{Optional: true, Description: "RFC 3339 time after which the canary is retired."},
			"enabled":      schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true)},
			"hint":         schema.StringAttribute{Computed: true, Description: "Non-secret fingerprint of the current value, for responders."},
			"version":      schema.Int64Attribute{Computed: true, Description: "Current value's version; rotation increments it."},
			"value": schema.StringAttribute{Optional: true, Computed: true, Sensitive: true,
				Description:   "The credential. Set it to import an externally minted one (e.g. a no-role cloud identity); otherwise the server mints it. Only known at creation.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown(), stringplanmodifier.RequiresReplace()}},
			"plant": computedSecret("Ready-to-plant text for the kind (JSON when the server returns structured fields). Only known at creation."),
		},
	}
}

// refresh copies the server's view; value and plant are not in it and keep what the state had ("" after import).
func (m *canaryModel) refresh(c *apiCanary) {
	m.ID, m.Name, m.Kind = types.StringValue(c.ID), types.StringValue(c.Name), types.StringValue(c.Kind)
	m.RotateEvery, m.Enabled, m.Hint = types.StringValue(c.RotateEvery), types.BoolValue(c.Enabled), types.StringValue(c.Hint)
	m.Version, m.ExpiresAt = types.Int64Value(c.Version), types.StringPointerValue(c.ExpiresAt)
	if m.Value.IsNull() || m.Value.IsUnknown() {
		m.Value = types.StringValue("")
	}
	if m.Plant.IsNull() || m.Plant.IsUnknown() {
		m.Plant = types.StringValue("")
	}
}

// plantText returns plant as text: a JSON string unquoted, anything else as its JSON.
func plantText(raw json.RawMessage) string {
	var s string
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return string(raw)
}

func (r *canaryResource) patch(ctx context.Context, m *canaryModel) error {
	return r.c.do(ctx, http.MethodPatch, "/api/v1/canaries/"+esc(m.ID.ValueString()),
		map[string]any{"enabled": m.Enabled.ValueBool(), "rotate_every": m.RotateEvery.ValueString(), "expires_at": m.ExpiresAt.ValueStringPointer()}, nil)
}

func (r *canaryResource) read(ctx context.Context, m *canaryModel) error {
	c, err := findByID(ctx, r.c, "/api/v1/canaries", m.ID.ValueString(), func(c *apiCanary) string { return c.ID })
	if err == nil {
		m.refresh(c)
	}
	return err
}

func (r *canaryResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m canaryModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	body := map[string]any{"name": m.Name.ValueString(), "kind": m.Kind.ValueString(), "rotate_every": m.RotateEvery.ValueString()}
	if !m.ExpiresAt.IsNull() {
		body["expires_at"] = m.ExpiresAt.ValueString()
	}
	if v := m.Value.ValueString(); !m.Value.IsUnknown() && v != "" {
		body["value"] = v
	}
	var c apiCanary
	if err := r.c.do(ctx, http.MethodPost, "/api/v1/canaries", body, &c); err != nil {
		resp.Diagnostics.AddError("Creating Holdfast canary", err.Error())
		return
	}
	enabled := m.Enabled.ValueBool()
	m.Value, m.Plant = types.StringValue(c.Value), types.StringValue(plantText(c.Plant))
	m.refresh(&c)
	if !enabled { // created enabled; the API toggles it separately
		m.Enabled = types.BoolValue(false)
		if err := r.patch(ctx, &m); err != nil {
			resp.Diagnostics.AddError("Disabling Holdfast canary", err.Error())
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *canaryResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m canaryModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	err := r.read(ctx, &m)
	if errors.Is(err, errNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading Holdfast canary", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *canaryResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m canaryModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	if err := r.patch(ctx, &m); err != nil {
		resp.Diagnostics.AddError("Updating Holdfast canary", err.Error())
		return
	}
	if err := r.read(ctx, &m); err != nil {
		resp.Diagnostics.AddError("Reading Holdfast canary", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *canaryResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m canaryModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	// the server revokes every planted copy before deleting the canary
	if err := r.c.do(ctx, http.MethodDelete, "/api/v1/canaries/"+esc(m.ID.ValueString()), nil, nil); err != nil && !errors.Is(err, errNotFound) {
		resp.Diagnostics.AddError("Deleting Holdfast canary", err.Error())
	}
}

type canaryPlacementResource struct{ base }

func newCanaryPlacementResource() resource.Resource { return &canaryPlacementResource{} }

type canaryPlacementModel struct {
	ID            types.String `tfsdk:"id"`
	CanaryID      types.String `tfsdk:"canary_id"`
	Store         types.String `tfsdk:"store"`
	Path          types.String `tfsdk:"path"`
	ClusterID     types.String `tfsdk:"cluster_id"`
	State         types.String `tfsdk:"state"`
	Version       types.String `tfsdk:"version"`
	CanaryVersion types.Int64  `tfsdk:"canary_version"`
	Error         types.String `tfsdk:"error"`
}

// apiPlacement is the POST response and an element of GET /api/v1/canaries/{id}/placements.
type apiPlacement struct {
	ID            string  `json:"id"`
	CanaryID      string  `json:"canary_id"`
	ClusterID     *string `json:"cluster_id"`
	Store         string  `json:"store"`
	Path          string  `json:"path"`
	Version       any     `json:"version"` // the store's own version id; its JSON type depends on the store
	CanaryVersion int64   `json:"canary_version"`
	State         string  `json:"state"`
	Error         string  `json:"error"`
}

func (r *canaryPlacementResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_canary_placement"
}

func (r *canaryPlacementResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Plants a canary into a secret store through a Holdfast runner, which holds the store's credentials. " +
			"Planting is asynchronous: `state` goes pending → planted (or failed) on a later refresh. Destroying it queues a revoke in the store.",
		Attributes: map[string]schema.Attribute{
			"id":        idAttr(),
			"canary_id": replaceReq("holdfast_canary id."),
			"store": replaceReq("vault, aws_secretsmanager, aws_ssm, azure_keyvault, gcp_secretmanager, kubernetes, github_actions, " +
				"onepassword, doppler, postgres_row, document, aws_iam or beacon."),
			"path":           replaceReq("Where in the store, e.g. kv/prod/payments (vault) or namespace/secret-name (kubernetes)."),
			"cluster_id":     replaceOpt("Runner cluster that plants it. Default: chosen by the server."),
			"state":          schema.StringAttribute{Computed: true, Description: "pending, planted, failed or revoking."},
			"version":        schema.StringAttribute{Computed: true, Description: "The store's version id of the planted secret."},
			"canary_version": schema.Int64Attribute{Computed: true, Description: "Canary version currently planted."},
			"error":          schema.StringAttribute{Computed: true, Description: "Last planting error, if any."},
		},
	}
}

func (m *canaryPlacementModel) refresh(p *apiPlacement) {
	m.ID, m.CanaryID, m.Store, m.Path = types.StringValue(p.ID), types.StringValue(p.CanaryID), types.StringValue(p.Store), types.StringValue(p.Path)
	m.ClusterID, m.State, m.Error = types.StringValue(""), types.StringValue(p.State), types.StringValue(p.Error)
	if p.ClusterID != nil {
		m.ClusterID = types.StringValue(*p.ClusterID)
	}
	m.Version, m.CanaryVersion = types.StringValue(""), types.Int64Value(p.CanaryVersion)
	if p.Version != nil {
		m.Version = types.StringValue(fmt.Sprint(p.Version))
	}
}

func (r *canaryPlacementResource) coll(m *canaryPlacementModel) string {
	return "/api/v1/canaries/" + esc(m.CanaryID.ValueString()) + "/placements"
}

func (r *canaryPlacementResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m canaryPlacementModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	body := map[string]string{"store": m.Store.ValueString(), "path": m.Path.ValueString()}
	if v := m.ClusterID.ValueString(); !m.ClusterID.IsUnknown() && v != "" {
		body["cluster_id"] = v
	}
	var p apiPlacement
	if err := r.c.do(ctx, http.MethodPost, r.coll(&m), body, &p); err != nil {
		resp.Diagnostics.AddError("Creating Holdfast canary placement", err.Error())
		return
	}
	m.refresh(&p)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *canaryPlacementResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m canaryPlacementModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	p, err := findByID(ctx, r.c, r.coll(&m), m.ID.ValueString(), func(p *apiPlacement) string { return p.ID })
	if errors.Is(err, errNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading Holdfast canary placement", err.Error())
		return
	}
	m.refresh(p)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// Update is never called: every argument forces replacement.
func (r *canaryPlacementResource) Update(context.Context, resource.UpdateRequest, *resource.UpdateResponse) {
}

func (r *canaryPlacementResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m canaryPlacementModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.do(ctx, http.MethodDelete, r.coll(&m)+"/"+esc(m.ID.ValueString()), nil, nil); err != nil && !errors.Is(err, errNotFound) {
		resp.Diagnostics.AddError("Deleting Holdfast canary placement", err.Error())
	}
}

// ImportState takes "<canary_id>/<placement_id>": placements are listed per canary.
func (r *canaryPlacementResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	cid, pid, ok := strings.Cut(req.ID, "/")
	if !ok || cid == "" || pid == "" {
		resp.Diagnostics.AddError("Invalid import id", "Use <canary_id>/<placement_id>.")
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("canary_id"), cid)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), pid)...)
}
