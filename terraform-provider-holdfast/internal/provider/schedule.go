package provider

import (
	"context"
	"errors"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type scheduleResource struct{ base }

func newScheduleResource() resource.Resource { return &scheduleResource{} }

type scheduleModel struct {
	ID           types.String `tfsdk:"id"`
	Name         types.String `tfsdk:"name"`
	AgentID      types.String `tfsdk:"agent_id"`
	ClusterID    types.String `tfsdk:"cluster_id"`
	Target       types.String `tfsdk:"target"`
	ScenarioIDs  []string     `tfsdk:"scenario_ids"`
	EgressAllow  types.List   `tfsdk:"egress_allow"`
	IntervalSecs types.Int64  `tfsdk:"interval_secs"`
	Enabled      types.Bool   `tfsdk:"enabled"`
	ApprovedBy   types.String `tfsdk:"approved_by"`
}

// apiSchedule is an element of GET /api/v1/schedules.
type apiSchedule struct {
	ID           string   `json:"id"`
	ClusterID    string   `json:"cluster_id"`
	Name         string   `json:"name"`
	ScenarioIDs  []string `json:"scenario_ids"`
	Target       string   `json:"target"`
	EgressAllow  []string `json:"egress_allow"`
	IntervalSecs int64    `json:"interval_secs"`
	ApprovedBy   string   `json:"approved_by"`
	Enabled      bool     `json:"enabled"`
	AgentID      *string  `json:"agent_id"`
}

func (r *scheduleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_schedule"
}

// replaceOpt is an optional attribute the server may fill in (from the agent) and cannot change in place.
func replaceOpt(desc string) schema.StringAttribute {
	return schema.StringAttribute{Optional: true, Computed: true, Description: desc,
		PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown(), stringplanmodifier.RequiresReplace()}}
}

func replaceReq(desc string) schema.StringAttribute {
	return schema.StringAttribute{Required: true, Description: desc, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}}
}

func (r *scheduleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A recurring, pre-approved attack run. Creating one is the approval, so the token needs the approver role. " +
			"The API can only enable or disable a schedule in place; any other change replaces it.",
		Attributes: map[string]schema.Attribute{
			"id":         idAttr(),
			"name":       replaceReq("Schedule name."),
			"agent_id":   schema.StringAttribute{Optional: true, Description: "Registered agent to attack (holdfast_agent.x.id). Sets cluster_id, target and egress_allow.", PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"cluster_id": replaceOpt("Cluster whose runner runs the attacks. Required without agent_id."),
			"target":     replaceOpt("Target name. Required without agent_id."),
			"scenario_ids": schema.ListAttribute{ElementType: types.StringType, Required: true, Description: "Scenario ids, e.g. from data.holdfast_scenarios.",
				PlanModifiers: []planmodifier.List{listplanmodifier.RequiresReplace()}},
			"egress_allow": schema.ListAttribute{ElementType: types.StringType, Optional: true, Computed: true, Description: "Hosts the target may reach.",
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown(), listplanmodifier.RequiresReplace()}},
			"interval_secs": schema.Int64Attribute{Required: true, Description: "Seconds between runs (the server enforces a minimum).",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()}},
			"enabled":     schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true), Description: "Re-enabling re-approves the schedule under the token's user."},
			"approved_by": schema.StringAttribute{Computed: true, Description: "Who approved the schedule.", PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
		},
	}
}

func (m *scheduleModel) refresh(s *apiSchedule) {
	m.ID, m.Name, m.ClusterID, m.Target = types.StringValue(s.ID), types.StringValue(s.Name), types.StringValue(s.ClusterID), types.StringValue(s.Target)
	m.ScenarioIDs, m.EgressAllow = nonNil(s.ScenarioIDs), listOf(s.EgressAllow)
	m.IntervalSecs, m.Enabled, m.ApprovedBy = types.Int64Value(s.IntervalSecs), types.BoolValue(s.Enabled), types.StringValue(s.ApprovedBy)
	m.AgentID = types.StringPointerValue(s.AgentID)
}

func (r *scheduleResource) find(ctx context.Context, id string) (*apiSchedule, error) {
	return findByID(ctx, r.c, "/api/v1/schedules", id, func(s *apiSchedule) string { return s.ID })
}

func (r *scheduleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m scheduleModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	body := map[string]any{"name": m.Name.ValueString(), "scenario_ids": m.ScenarioIDs, "interval_secs": m.IntervalSecs.ValueInt64(),
		"agent_id": m.AgentID.ValueString(), "cluster_id": m.ClusterID.ValueString(), "target": m.Target.ValueString(), "egress_allow": stringList(ctx, m.EgressAllow)}
	var out struct {
		ID string `json:"id"`
	}
	if err := r.c.do(ctx, http.MethodPost, "/api/v1/schedules", body, &out); err != nil {
		resp.Diagnostics.AddError("Creating Holdfast schedule", err.Error())
		return
	}
	if !m.Enabled.ValueBool() { // created enabled; the API toggles it separately
		if err := r.c.do(ctx, http.MethodPatch, "/api/v1/schedules/"+esc(out.ID), map[string]bool{"enabled": false}, nil); err != nil {
			resp.Diagnostics.AddError("Disabling Holdfast schedule", err.Error())
		}
	}
	s, err := r.find(ctx, out.ID)
	if err != nil {
		resp.Diagnostics.AddError("Reading Holdfast schedule", err.Error())
		return
	}
	m.refresh(s)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *scheduleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m scheduleModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	s, err := r.find(ctx, m.ID.ValueString())
	if errors.Is(err, errNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading Holdfast schedule", err.Error())
		return
	}
	m.refresh(s)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *scheduleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m scheduleModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.do(ctx, http.MethodPatch, "/api/v1/schedules/"+esc(m.ID.ValueString()), map[string]bool{"enabled": m.Enabled.ValueBool()}, nil); err != nil {
		resp.Diagnostics.AddError("Updating Holdfast schedule", err.Error())
		return
	}
	s, err := r.find(ctx, m.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Reading Holdfast schedule", err.Error())
		return
	}
	m.refresh(s)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *scheduleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m scheduleModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.do(ctx, http.MethodDelete, "/api/v1/schedules/"+esc(m.ID.ValueString()), nil, nil); err != nil && !errors.Is(err, errNotFound) {
		resp.Diagnostics.AddError("Deleting Holdfast schedule", err.Error())
	}
}
