// Package yamlguard checks untrusted YAML before gopkg.in/yaml.v3 decodes it into Go values. yaml.v3 compares
// every mapping key with every later one and formats an error string for each duplicate pair, so a 30 KB mapping
// that repeats one key costs seconds of CPU and a 1 MB one takes the process down. Decoding into a yaml.Node skips
// that check, so Check parses to nodes first and refuses duplicate keys and oversized mappings in linear time.
package yamlguard

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// MaxKeys caps the keys in one mapping; no scenario, policy or Sigma rule comes near it.
const MaxKeys = 1000

// Check validates every document in b. Errors from the YAML parser itself are returned as they are.
func Check(b []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var n yaml.Node
		if err := dec.Decode(&n); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		if err := Node(&n); err != nil {
			return err
		}
	}
}

// Node validates one parsed tree.
func Node(n *yaml.Node) error {
	if n.Kind == yaml.MappingNode {
		if len(n.Content) > 2*MaxKeys {
			return fmt.Errorf("yaml: line %d: mapping has more than %d keys", n.Line, MaxKeys)
		}
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind == yaml.ScalarNode {
				if seen[k.Value] {
					return fmt.Errorf("yaml: line %d: mapping key %q already defined", k.Line, k.Value)
				}
				seen[k.Value] = true
			}
		}
	}
	for _, c := range n.Content {
		if err := Node(c); err != nil {
			return err
		}
	}
	return nil
}
