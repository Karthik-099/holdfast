package server

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// withPacks appends the private packs of scenarios.extra_dirs to the built-in library, verified per pkg/scenario
// LoadPack: manifest hashes, the pack signature when a key is configured, no id shared with a built-in.
func (s *Server) withPacks(builtin []*scenario.Scenario) ([]*scenario.Scenario, error) {
	c := s.Cfg.Scenarios
	if len(c.ExtraDirs) == 0 {
		return builtin, nil
	}
	var pub *ecdsa.PublicKey
	if c.PackPublicKey != "" {
		k, err := evidence.LoadPublicKey(c.PackPublicKey)
		if err != nil {
			return nil, fmt.Errorf("scenarios.pack_public_key: %w", err)
		}
		pub = k
	}
	return scenario.LoadPacks(builtin, c.ExtraDirs, pub)
}

// sameContent refuses a scenario file that changed after it was parsed (and, for a pack, verified): the stored
// YAML must be exactly the bytes checked.
func sameContent(sc *scenario.Scenario, raw []byte) error {
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != sc.SHA256 {
		return fmt.Errorf("%s changed while loading; refusing it", sc.Path)
	}
	return nil
}
