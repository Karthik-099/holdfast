package stores

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func init() {
	register("onepassword",
		"path vault-uuid/item-title (1Password Connect); env OP_CONNECT_HOST, OP_CONNECT_TOKEN",
		checkOnePasswordPath, openOnePassword)
}

var opVaultID = regexp.MustCompile(`^[a-z0-9]{26}$`)

func checkOnePasswordPath(p string) error {
	parts, err := splitN(p, 2, "vault-uuid/item-title")
	if err != nil {
		return err
	}
	if !opVaultID.MatchString(parts[0]) {
		return errors.New("vault must be a 26-character 1Password vault UUID")
	}
	if strings.ContainsAny(parts[1], `"\`) {
		return errors.New(`item title must not contain " or \`)
	}
	return checkSegments(p)
}

type onePassword struct{ base, token string }

func openOnePassword(env Env) (Store, error) {
	if env("OP_CONNECT_TOKEN") == "" {
		return nil, errors.New("OP_CONNECT_TOKEN is required")
	}
	base, err := apiBase("OP_CONNECT_HOST", env("OP_CONNECT_HOST"))
	if err != nil {
		return nil, err
	}
	return &onePassword{base: base, token: env("OP_CONNECT_TOKEN")}, nil
}

type opField struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Type  string `json:"type"`
}

type opItem struct {
	ID       string            `json:"id,omitempty"`
	Title    string            `json:"title"`
	Category string            `json:"category"`
	Vault    map[string]string `json:"vault"`
	Fields   []opField         `json:"fields,omitempty"`
	Version  int               `json:"version,omitempty"`
}

func (o *onePassword) call(ctx context.Context, op, method, path string, in, out any) error {
	return apiJSON(ctx, defaultClient, op, method, o.base+path, map[string]string{"Authorization": "Bearer " + o.token}, in, out)
}

// find returns the items collection path and the path of the item titled as in p (ErrNotFound if none).
func (o *onePassword) find(ctx context.Context, p string) (string, string, error) {
	vault, title, _ := strings.Cut(p, "/")
	items := "/v1/vaults/" + url.PathEscape(vault) + "/items"
	var found []opItem
	if err := o.call(ctx, "1password find item", http.MethodGet, items+"?filter="+url.QueryEscape(`title eq "`+title+`"`), nil, &found); err != nil {
		return items, "", err
	}
	if len(found) == 0 {
		return items, "", fmt.Errorf("1password find item: %w", ErrNotFound)
	}
	return items, items + "/" + url.PathEscape(found[0].ID), nil
}

func (o *onePassword) Plant(ctx context.Context, p string, s Secret) (Result, error) {
	vault, title, _ := strings.Cut(p, "/")
	items, itemPath, err := o.find(ctx, p)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Result{}, err
	}
	m := s.Map()
	keys := slices.Sorted(maps.Keys(m))
	item := opItem{Title: title, Category: "API_CREDENTIAL", Vault: map[string]string{"id": vault}}
	for _, k := range keys {
		item.Fields = append(item.Fields, opField{Label: k, Value: m[k], Type: "CONCEALED"})
	}
	var out opItem
	if itemPath == "" {
		err = o.call(ctx, "1password create item", http.MethodPost, items, item, &out)
	} else {
		item.ID = itemPath[strings.LastIndex(itemPath, "/")+1:]
		err = o.call(ctx, "1password replace item", http.MethodPut, itemPath, item, &out)
	}
	if err != nil {
		return Result{}, err
	}
	return Result{Version: strconv.Itoa(out.Version)}, nil
}

func (o *onePassword) Rotate(ctx context.Context, p string, s Secret) (Result, error) {
	return o.Plant(ctx, p, s)
}

func (o *onePassword) Revoke(ctx context.Context, p string) error {
	_, itemPath, err := o.find(ctx, p)
	if err != nil {
		return err
	}
	return o.call(ctx, "1password delete item", http.MethodDelete, itemPath, nil, nil)
}

func (o *onePassword) Verify(ctx context.Context, p, value string) error {
	_, itemPath, err := o.find(ctx, p)
	if err != nil {
		return err
	}
	var item opItem
	if err := o.call(ctx, "1password get item", http.MethodGet, itemPath, nil, &item); err != nil {
		return err
	}
	held := map[string]string{}
	for _, f := range item.Fields {
		held[f.Label] = f.Value
	}
	return contains(heldValues(held), value)
}
