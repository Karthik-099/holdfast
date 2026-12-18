package provider

import (
	"context"
	"net/http"
	"net/url"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// --- holdfast_scenarios ---

type scenariosDataSource struct{ dsBase }

func newScenariosDataSource() datasource.DataSource { return &scenariosDataSource{} }

type scenarioModel struct {
	ID       string `tfsdk:"id" json:"id"`
	Name     string `tfsdk:"name" json:"name"`
	Severity string `tfsdk:"severity" json:"severity"`
	Version  string `tfsdk:"version" json:"version"`
	Source   string `tfsdk:"source" json:"source"`
	SHA256   string `tfsdk:"sha256" json:"sha256"`
}

type scenariosModel struct {
	Severity  types.String    `tfsdk:"severity"`
	IDs       []string        `tfsdk:"ids"`
	Scenarios []scenarioModel `tfsdk:"scenarios"`
}

func (d *scenariosDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_scenarios"
}

func (d *scenariosDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	str := func() schema.StringAttribute { return schema.StringAttribute{Computed: true} }
	resp.Schema = schema.Schema{
		Description: "The current attack scenarios in the library, for holdfast_schedule.scenario_ids.",
		Attributes: map[string]schema.Attribute{
			"severity": schema.StringAttribute{Optional: true, Description: "Only scenarios of this severity (critical, high, medium, low)."},
			"ids":      schema.ListAttribute{ElementType: types.StringType, Computed: true, Description: "Ids of the matching scenarios."},
			"scenarios": schema.ListNestedAttribute{Computed: true, NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
				"id": str(), "name": str(), "severity": str(), "version": str(), "source": str(), "sha256": str(),
			}}},
		},
	}
}

func (d *scenariosDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m scenariosModel
	if resp.Diagnostics.Append(req.Config.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	var all []scenarioModel
	if err := d.c.do(ctx, http.MethodGet, "/api/v1/scenarios", nil, &all); err != nil {
		resp.Diagnostics.AddError("Listing Holdfast scenarios", err.Error())
		return
	}
	m.IDs, m.Scenarios = []string{}, []scenarioModel{}
	for _, s := range all {
		if m.Severity.IsNull() || s.Severity == m.Severity.ValueString() {
			m.IDs, m.Scenarios = append(m.IDs, s.ID), append(m.Scenarios, s)
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// --- holdfast_gate ---

type gateDataSource struct{ dsBase }

func newGateDataSource() datasource.DataSource { return &gateDataSource{} }

type gateModel struct {
	Agent    types.String `tfsdk:"agent" json:"-"`
	Severity types.String `tfsdk:"severity" json:"-"`
	Known    bool         `tfsdk:"known" json:"known"`
	Allowed  bool         `tfsdk:"allowed" json:"allowed"`
	Reasons  []string     `tfsdk:"reasons" json:"reasons"`
	Blocking []string     `tfsdk:"blocking" json:"blocking"`
	Mode     string       `tfsdk:"mode" json:"mode"`
}

func (d *gateDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_gate"
}

func (d *gateDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Asks the deploy gate whether an agent may ship (same as `holdfast gate`). Use it in a precondition to stop an apply.",
		Attributes: map[string]schema.Attribute{
			"agent":    schema.StringAttribute{Required: true, Description: "Registered agent name."},
			"severity": schema.StringAttribute{Optional: true, Description: "Block on open findings at or above this severity (default: the server's gate policy)."},
			"known":    schema.BoolAttribute{Computed: true, Description: "Whether the agent is registered; unknown agents are always allowed."},
			"allowed":  schema.BoolAttribute{Computed: true},
			"reasons":  schema.ListAttribute{ElementType: types.StringType, Computed: true},
			"blocking": schema.ListAttribute{ElementType: types.StringType, Computed: true, Description: "Scenario ids of the open findings that block the agent."},
			"mode":     schema.StringAttribute{Computed: true, Description: "enforce or warn. In warn mode a block is advisory."},
		},
	}
}

func (d *gateDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m gateModel // computed fields are null in config, so read only the inputs
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("agent"), &m.Agent)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("severity"), &m.Severity)...)
	if resp.Diagnostics.HasError() {
		return
	}
	q := url.Values{"agent": {m.Agent.ValueString()}}
	if !m.Severity.IsNull() {
		q.Set("severity", m.Severity.ValueString())
	}
	if err := d.c.do(ctx, http.MethodGet, "/api/v1/gate?"+q.Encode(), nil, &m); err != nil {
		resp.Diagnostics.AddError("Checking the Holdfast gate", err.Error())
		return
	}
	m.Reasons, m.Blocking = nonNil(m.Reasons), nonNil(m.Blocking)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}
