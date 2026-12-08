package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMCPToolsAreDocumented keeps every MCP tool named in the user docs. It
// replaces scripts/check_docs_drift.sh, which no CI workflow ran.
func TestMCPToolsAreDocumented(t *testing.T) {
	docs := []string{"README.md", "docs/MCP.md", "docs/EXAMPLES.md"}
	text := map[string]string{}
	for _, doc := range docs {
		data, err := os.ReadFile(filepath.Join("..", "..", doc))
		if err != nil {
			t.Fatalf("read %s: %v", doc, err)
		}
		text[doc] = string(data)
	}
	tools := mcpTools()
	if len(tools) == 0 {
		t.Fatal("mcpTools() returned no tools")
	}
	for _, tool := range tools {
		name, _ := tool["name"].(string)
		for _, doc := range docs {
			if !strings.Contains(text[doc], "`"+name+"`") {
				t.Errorf("MCP tool %q is missing from %s; document it there", name, doc)
			}
		}
	}
}
