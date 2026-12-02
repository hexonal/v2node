package conf

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFromPathValidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	// Valid config loads cleanly and populates default RetryCount.
	if err := os.WriteFile(cfgPath, []byte(`{"Log":{"Level":"warning"},"Nodes":[{"ApiHost":"https://example.com","NodeID":1,"ApiKey":"k"}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	c := New()
	if err := c.LoadFromPath(cfgPath); err != nil {
		t.Fatalf("LoadFromPath valid config: %v", err)
	}
	if len(c.NodeConfigs) != 1 || c.NodeConfigs[0].RetryCount == nil || *c.NodeConfigs[0].RetryCount != DefaultNodeRetryCount {
		t.Fatalf("unexpected NodeConfigs: %+v", c.NodeConfigs)
	}

	// Corrupt JSON must fail without mutating a previously loaded Conf when validated into a candidate.
	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{invalid-json`), 0644); err != nil {
		t.Fatal(err)
	}
	candidate := New()
	if err := candidate.LoadFromPath(badPath); err == nil {
		t.Fatal("expected LoadFromPath to reject invalid JSON")
	}
}
