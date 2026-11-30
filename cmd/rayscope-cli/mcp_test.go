package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestMain lets the test binary stand in for rayscope-cli: with
// RAYSCOPE_TEST_CLI_ARGS set it runs main() with those arguments, so the MCP
// smoke test exercises the real stdio server end to end.
func TestMain(m *testing.M) {
	if args := os.Getenv("RAYSCOPE_TEST_CLI_ARGS"); args != "" {
		os.Args = append([]string{"rayscope-cli"}, strings.Fields(args)...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// expectedTools must all be registered; other tools may exist too.
var expectedTools = []string{
	"http_request", "run_curl", "waf_matrix", "compare_edge_origin", "tls_inspect", "dns_lookup", "cf_trace",
	"list_history", "get_history", "annotate_history", "list_suites", "get_suite", "save_suite", "add_test",
	"run_suite", "ua_presets", "list_customers", "active_customer", "set_active_customer", "cf_pull", "cf_data",
	"cf_get", "cf_ray", "origin_exposure", "port_scan",
}

func TestMCPServerSmoke(t *testing.T) {
	home := t.TempDir()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "RAYSCOPE_TEST_CLI_ARGS=mcp", "RAYSCOPE_HOME="+home, "RAYSCOPE_CF_IPS=off")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "rayscope-test", Version: "0"}, nil)
	cs, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal("connect:", err)
	}
	defer cs.Close()

	if init := cs.InitializeResult(); init == nil || init.ServerInfo == nil || init.ServerInfo.Name != "rayscope" || init.Instructions == "" {
		t.Errorf("initialize result = %+v", init)
	}

	seen := map[string]bool{}
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			t.Fatal("list tools:", err)
		}
		if seen[tool.Name] {
			t.Errorf("duplicate tool %q", tool.Name)
		}
		seen[tool.Name] = true
		if strings.TrimSpace(tool.Description) == "" {
			t.Errorf("%s has no description", tool.Name)
		}
		b, err := json.Marshal(tool.InputSchema)
		if err != nil || tool.InputSchema == nil {
			t.Errorf("%s has no input schema (%v)", tool.Name, err)
			continue
		}
		var schema struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(b, &schema) != nil || schema.Type != "object" {
			t.Errorf("%s input schema is not an object: %s", tool.Name, b)
		}
	}
	for _, name := range expectedTools {
		if !seen[name] {
			t.Errorf("tool %q is not registered", name)
		}
	}

	// One offline round trip.
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "ua_presets", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("ua_presets: %v %+v", err, res)
	}
	b, _ := json.Marshal(res.StructuredContent)
	if !strings.Contains(string(b), `"presets"`) || !strings.Contains(string(b), "googlebot") {
		t.Errorf("ua_presets result = %s", b)
	}
}
