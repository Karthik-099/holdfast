package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// Client is an MCP session over Streamable HTTP for callers outside discovery (holdfast paths import).
type Client struct{ s *session }

// Dial opens a session. auth is the Authorization header value ("" for none); hc decides what may be reached.
func Dial(ctx context.Context, endpoint, auth string, hc *http.Client) (*Client, error) {
	s := &session{url: endpoint, hdrName: "Authorization", hdrValue: auth, http: hc}
	if _, err := s.initialize(ctx, "2025-06-18", "holdfast-cli"); err != nil {
		return nil, err
	}
	return &Client{s}, nil
}

// CallTool calls a tool and returns its structured content, or its first text content when that is JSON.
func (c *Client) CallTool(ctx context.Context, name string, args any) (json.RawMessage, error) {
	var res struct {
		IsError    bool            `json:"isError"`
		Structured json.RawMessage `json:"structuredContent"`
		Content    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if _, err := c.s.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, &res); err != nil {
		return nil, err
	}
	text := ""
	for _, ct := range res.Content {
		if ct.Type == "text" {
			text = ct.Text
			break
		}
	}
	if res.IsError {
		return nil, fmt.Errorf("%s: %.300s", name, text)
	}
	if len(res.Structured) > 0 && string(res.Structured) != "null" {
		return res.Structured, nil
	}
	if json.Valid([]byte(text)) {
		return json.RawMessage(text), nil
	}
	return nil, errors.New(name + ": the tool returned no JSON")
}
