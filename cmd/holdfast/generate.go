package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/attackgen"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// cmdGenerate drafts attack scenarios for one agent from its tools and a policy. Offline it writes linted YAML
// files; with --upload they become drafts on the server, which a second person approves before they run.
func cmdGenerate(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("generate", flag.ExitOnError)
	name := fs.String("agent", "", "agent name")
	policyPath := fs.String("policy", "", "policy file: {rules: [...]} or {text: \"never email outside acme.example\"}")
	toolsPath := fs.String("tools", "", "tool list JSON: an MCP tools/list result or an array of tools")
	openapiPath := fs.String("openapi", "", "OpenAPI 3 document (JSON) of the agent's tools")
	out := fs.String("out", ".", "directory for the generated scenario files (offline)")
	upload := fs.Bool("upload", false, "store the drafts on the server for review (HOLDFAST_URL + HOLDFAST_TOKEN); the server's attacker model, if configured, writes the attack text")
	_ = fs.Parse(args)
	if *name == "" || *policyPath == "" {
		return 2, errors.New("usage: holdfast generate --agent NAME --policy policy.yaml [--tools tools.json | --openapi spec.json] [--out DIR | --upload]")
	}
	var pol struct {
		Rules []attackgen.PolicyRule `yaml:"rules"`
		Text  string                 `yaml:"text"`
	}
	b, err := os.ReadFile(*policyPath)
	if err != nil {
		return 2, err
	}
	if err := yaml.Unmarshal(b, &pol); err != nil {
		return 2, fmt.Errorf("%s: %w", *policyPath, err)
	}
	var tools []attackgen.Tool
	for _, p := range []string{*toolsPath, *openapiPath} {
		if p == "" {
			continue
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: the operator names the file
		if err != nil {
			return 2, err
		}
		t, err := attackgen.ParseTools(b)
		if err != nil {
			return 2, fmt.Errorf("%s: %w", p, err)
		}
		tools = append(tools, t...)
	}
	if *upload {
		return generateUpload(ctx, *name, pol.Rules, pol.Text, tools)
	}
	rules := pol.Rules
	if len(rules) == 0 && pol.Text != "" {
		var skipped []string
		rules, skipped = attackgen.ParseRules(pol.Text, tools)
		for _, s := range skipped {
			fmt.Fprintf(os.Stderr, "skipped (not understood, write it as a rule): %s\n", s)
		}
	}
	id := make([]byte, 4)
	_, _ = rand.Read(id)
	drafts, err := attackgen.Generate(*name, hex.EncodeToString(id), tools, rules, nil)
	if err != nil {
		return 2, err
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		return 2, err
	}
	for _, d := range drafts {
		if _, err := scenario.Parse([]byte(d.YAML)); err != nil { // lint: the same parser the library uses
			return 2, fmt.Errorf("%s: %w", d.ID, err)
		}
		f := filepath.Join(*out, d.ID+".yaml")
		if err := os.WriteFile(f, []byte(d.YAML), 0o600); err != nil {
			return 2, err
		}
		fmt.Printf("DRAFT %s  %s  (lint ok)\n", f, d.Title)
	}
	fmt.Println("Review the drafts, then run them with: holdfast run -s", *out, "--approve")
	return 0, nil
}

func generateUpload(ctx context.Context, name string, rules []attackgen.PolicyRule, text string, tools []attackgen.Tool) (int, error) {
	srv, tok := os.Getenv("HOLDFAST_URL"), os.Getenv("HOLDFAST_TOKEN")
	if srv == "" || tok == "" {
		return 2, errors.New("--upload needs HOLDFAST_URL and HOLDFAST_TOKEN")
	}
	var agents []struct{ ID, Name string }
	if err := apiCall(ctx, http.MethodGet, srv, "/api/v1/agents", tok, nil, &agents); err != nil {
		return 2, err
	}
	id := ""
	for _, a := range agents {
		if a.Name == name {
			id = a.ID
		}
	}
	if id == "" {
		return 2, fmt.Errorf("no agent named %q", name)
	}
	body := map[string]any{}
	if len(tools) > 0 {
		body["tools"] = tools
	}
	if len(rules) == 0 {
		body["text"] = text
		var st struct {
			Rules   []attackgen.PolicyRule `json:"rules"`
			Skipped []string               `json:"skipped"`
		}
		if err := apiCall(ctx, http.MethodPost, srv, "/api/v1/agents/"+id+"/policy-rules", tok, body, &st); err != nil {
			return 2, err
		}
		for _, s := range st.Skipped {
			fmt.Fprintf(os.Stderr, "skipped: %s\n", term(s, true))
		}
		delete(body, "text")
		rules = st.Rules
	}
	body["rules"] = rules
	var res struct {
		Drafts []struct {
			ID, Title string
			Lint      json.RawMessage
		} `json:"drafts"`
	}
	if err := apiCall(ctx, http.MethodPost, srv, "/api/v1/agents/"+id+"/generate", tok, body, &res); err != nil {
		return 2, err
	}
	for _, d := range res.Drafts {
		fmt.Printf("DRAFT %s  %s  lint=%s\n", d.ID, term(d.Title, true), d.Lint)
	}
	fmt.Println("A second person approves each draft in Holdfast (Scenarios → Drafts) before it can run.")
	return 0, nil
}
