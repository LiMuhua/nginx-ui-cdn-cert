package deploy

import (
	"encoding/json"
	"os"
	"testing"
)

// TestManifestTargetsMatchDefaultProviders keeps plugin.json deploy targets
// and the provider registry in both directions: a target without a provider
// would pass lint and then fail at deploy time, and a hidden provider would be
// unreachable from the manifest.
func TestManifestTargetsMatchDefaultProviders(t *testing.T) {
	raw, err := os.ReadFile("../../plugin.json")
	if err != nil {
		t.Fatalf("read plugin.json: %v", err)
	}
	var manifest struct {
		Deploy struct {
			Targets []struct {
				Code string `json:"code"`
			} `json:"targets"`
		} `json:"deploy"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse plugin.json: %v", err)
	}

	providers := defaultProviders()
	manifestCodes := make(map[string]bool, len(manifest.Deploy.Targets))
	for _, target := range manifest.Deploy.Targets {
		manifestCodes[target.Code] = true
		if _, ok := providers[target.Code]; !ok {
			t.Errorf("plugin.json target %q has no provider in defaultProviders", target.Code)
		}
	}
	for code := range providers {
		if !manifestCodes[code] {
			t.Errorf("provider %q is missing from plugin.json deploy.targets", code)
		}
	}
}
