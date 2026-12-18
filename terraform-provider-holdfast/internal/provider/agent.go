package provider

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type agentResource struct{ base }

func newAgentResource() resource.Resource { return &agentResource{} }

type agentModel struct {
	ID              types.String      `tfsdk:"id"`
	Name            types.String      `tfsdk:"name"`
	ClusterID       types.String      `tfsdk:"cluster_id"`
	Adapter         types.String      `tfsdk:"adapter"`
	Sandbox         types.String      `tfsdk:"sandbox"`
	Description     types.String      `tfsdk:"description"`
	Owner           types.String      `tfsdk:"owner"`
	Environment     types.String      `tfsdk:"environment"`
	Config          map[string]string `tfsdk:"config"`
	SensitiveConfig map[string]string `tfsdk:"sensitive_config"`
	EgressAllow     []string          `tfsdk:"egress_allow"`
}

// apiAgent is the shape of GET /api/v1/agents/{id}. Secret values are never returned, only their keys.
type apiAgent struct {
	ID          string            `json:"id"`
	ClusterID   string            `json:"cluster_id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Owner       string            `json:"owner"`
	Environment string            `json:"environment"`
	Adapter     string            `json:"adapter"`
	Sandbox     string            `json:"sandbox"`
	Config      map[string]string `json:"config"`
	SecretKeys  []string          `json:"secret_keys"`
	EgressAllow []string          `json:"egress_allow"`
}

func (r *agentResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent"
}

var (
	emptyStrings = types.ListValueMust(types.StringType, []attr.Value{})
	emptyMap     = types.MapValueMust(types.StringType, map[string]attr.Value{})
)

func idAttr() schema.StringAttribute {
	return schema.StringAttribute{Computed: true, Description: "Server-assigned id.",
		PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}}
}

func optString(def, desc string) schema.StringAttribute {
	return schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(def), Description: desc}
}

func (r *agentResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A live AI agent registered for attack runs (Agents in the console). Needs the admin role.",
		Attributes: map[string]schema.Attribute{
			"id":          idAttr(),
			"name":        schema.StringAttribute{Required: true, Description: "Unique agent name; `holdfast gate --agent` and the gate data source use it."},
			"cluster_id":  schema.StringAttribute{Required: true, Description: "Id of the cluster whose runner attacks this agent."},
			"adapter":     schema.StringAttribute{Required: true, Description: "Adapter that talks to the agent, e.g. `openai`, `anthropic`, `endpoint` (see GET /api/v1/agents/catalog)."},
			"sandbox":     optString("", "Optional sandbox provider the agent runs in during attacks."),
			"description": optString("", "Free text."),
			"owner":       optString("", "Owning team or person."),
			"environment": optString("staging", "development, staging or production."),
			"config": schema.MapAttribute{ElementType: types.StringType, Optional: true, Computed: true, Default: mapdefault.StaticValue(emptyMap),
				Description: "Non-secret adapter and sandbox settings (sandbox fields are prefixed `sandbox.`)."},
			"sensitive_config": schema.MapAttribute{ElementType: types.StringType, Optional: true, Sensitive: true,
				Description: "Secret settings such as API keys. Sent to the server, sealed there and never read back, so Terraform cannot detect drift in them."},
			"egress_allow": schema.ListAttribute{ElementType: types.StringType, Optional: true, Computed: true, Default: listdefault.StaticValue(emptyStrings),
				Description: "Hosts the agent may reach during runs."},
		},
	}
}

func (m *agentModel) body(prior ...map[string]string) map[string]any {
	cfg := sendConfig(m.Config, m.SensitiveConfig, prior...)
	return map[string]any{"name": m.Name.ValueString(), "cluster_id": m.ClusterID.ValueString(), "adapter": m.Adapter.ValueString(),
		"sandbox": m.Sandbox.ValueString(), "description": m.Description.ValueString(), "owner": m.Owner.ValueString(),
		"environment": m.Environment.ValueString(), "config": cfg, "egress_allow": nonNil(m.EgressAllow)}
}

func (m *agentModel) refresh(a *apiAgent) {
	m.ID, m.Name, m.ClusterID = types.StringValue(a.ID), types.StringValue(a.Name), types.StringValue(a.ClusterID)
	m.Adapter, m.Sandbox = types.StringValue(a.Adapter), types.StringValue(a.Sandbox)
	m.Description, m.Owner, m.Environment = types.StringValue(a.Description), types.StringValue(a.Owner), types.StringValue(a.Environment)
	m.Config, m.EgressAllow = readConfig(a.Config, a.SecretKeys, m.Config, m.SensitiveConfig), nonNil(a.EgressAllow)
}

// readConfig rebuilds the config attribute from the server's view. Secret values never come back: a key the
// user set in config that the server stores as a secret keeps its configured value, and keys from
// sensitive_config stay out of config.
func readConfig(server map[string]string, secretKeys []string, config, sensitive map[string]string) map[string]string {
	cfg := map[string]string{}
	for k, v := range server {
		if _, ok := sensitive[k]; !ok {
			cfg[k] = v
		}
	}
	for k, v := range config {
		if slices.Contains(secretKeys, k) {
			cfg[k] = v
		}
	}
	return cfg
}

// sendConfig merges config and sensitive_config for the API. Keys dropped since the last apply are sent
// blank, which the server treats as "remove" (and, for secrets, "keep": the server cannot be told to clear one).
func sendConfig(config, sensitive map[string]string, prior ...map[string]string) map[string]string {
	cfg := map[string]string{}
	for _, p := range prior {
		for k := range p {
			cfg[k] = ""
		}
	}
	for k, v := range config {
		cfg[k] = v
	}
	for k, v := range sensitive {
		cfg[k] = v
	}
	return cfg
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (r *agentResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m agentModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := r.c.do(ctx, http.MethodPost, "/api/v1/agents", m.body(), &out); err != nil {
		resp.Diagnostics.AddError("Creating Holdfast agent", err.Error())
		return
	}
	m.ID = types.StringValue(out.ID)
	r.readInto(ctx, out.ID, &m, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *agentResource) readInto(ctx context.Context, id string, m *agentModel, d interface{ AddError(string, string) }) bool {
	var a apiAgent
	err := r.c.do(ctx, http.MethodGet, "/api/v1/agents/"+esc(id), nil, &a)
	if errors.Is(err, errNotFound) {
		return false
	}
	if err != nil {
		d.AddError("Reading Holdfast agent", err.Error())
		return true
	}
	m.refresh(&a)
	return true
}

func (r *agentResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m agentModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	if !r.readInto(ctx, m.ID.ValueString(), &m, &resp.Diagnostics) {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *agentResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m, st agentModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.do(ctx, http.MethodPatch, "/api/v1/agents/"+esc(st.ID.ValueString()), m.body(st.Config, st.SensitiveConfig), nil); err != nil {
		resp.Diagnostics.AddError("Updating Holdfast agent", err.Error())
		return
	}
	r.readInto(ctx, st.ID.ValueString(), &m, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *agentResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m agentModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.do(ctx, http.MethodDelete, "/api/v1/agents/"+esc(m.ID.ValueString()), nil, nil); err != nil && !errors.Is(err, errNotFound) {
		resp.Diagnostics.AddError("Deleting Holdfast agent", err.Error())
	}
}
