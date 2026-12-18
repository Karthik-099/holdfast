package provider

import (
	"context"
	"errors"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type notifierResource struct{ base }

func newNotifierResource() resource.Resource { return &notifierResource{} }

type notifierModel struct {
	ID           types.String `tfsdk:"id"`
	Name         types.String `tfsdk:"name"`
	URL          types.String `tfsdk:"url"`
	Format       types.String `tfsdk:"format"`
	OnlyBreaches types.Bool   `tfsdk:"only_breaches"`
	Posture      types.Bool   `tfsdk:"posture_alerts"`
}

// apiNotifier is an element of GET /api/v1/notifiers.
type apiNotifier struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	URL          string `json:"url"`
	Format       string `json:"format"`
	OnlyBreaches bool   `json:"only_breaches"`
	Posture      bool   `json:"posture_alerts"`
}

func (r *notifierResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_notifier"
}

func replaceBool(def bool, desc string) schema.BoolAttribute {
	return schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(def), Description: desc,
		PlanModifiers: []planmodifier.Bool{boolplanmodifier.RequiresReplace()}}
}

func (r *notifierResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A webhook notifier for verdicts and posture alerts. The API has no update, so every change replaces it. Needs the admin role.",
		Attributes: map[string]schema.Attribute{
			"id":   idAttr(),
			"name": replaceReq("Notifier name."),
			"url": schema.StringAttribute{Required: true, Sensitive: true, Description: "Absolute https webhook URL (often a secret, e.g. a Slack incoming webhook).",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"format": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("generic"), Description: "generic, slack or teams.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"only_breaches":  replaceBool(false, "Only notify on BREACHED verdicts."),
			"posture_alerts": replaceBool(true, "Also send posture alerts."),
		},
	}
}

func (r *notifierResource) read(ctx context.Context, m *notifierModel) error {
	n, err := findByID(ctx, r.c, "/api/v1/notifiers", m.ID.ValueString(), func(n *apiNotifier) string { return n.ID })
	if err != nil {
		return err
	}
	m.Name, m.URL, m.Format = types.StringValue(n.Name), types.StringValue(n.URL), types.StringValue(n.Format)
	m.OnlyBreaches, m.Posture = types.BoolValue(n.OnlyBreaches), types.BoolValue(n.Posture)
	return nil
}

func (r *notifierResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m notifierModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	var out struct {
		ID string `json:"id"`
	}
	body := map[string]any{"name": m.Name.ValueString(), "url": m.URL.ValueString(), "format": m.Format.ValueString(),
		"only_breaches": m.OnlyBreaches.ValueBool(), "posture_alerts": m.Posture.ValueBool()}
	if err := r.c.do(ctx, http.MethodPost, "/api/v1/notifiers", body, &out); err != nil {
		resp.Diagnostics.AddError("Creating Holdfast notifier", err.Error())
		return
	}
	m.ID = types.StringValue(out.ID)
	if err := r.read(ctx, &m); err != nil {
		resp.Diagnostics.AddError("Reading Holdfast notifier", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *notifierResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m notifierModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	err := r.read(ctx, &m)
	if errors.Is(err, errNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading Holdfast notifier", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// Update is never called: every attribute requires replacement.
func (r *notifierResource) Update(context.Context, resource.UpdateRequest, *resource.UpdateResponse) {
}

func (r *notifierResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m notifierModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &m)...); resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.do(ctx, http.MethodDelete, "/api/v1/notifiers/"+esc(m.ID.ValueString()), nil, nil); err != nil && !errors.Is(err, errNotFound) {
		resp.Diagnostics.AddError("Deleting Holdfast notifier", err.Error())
	}
}
