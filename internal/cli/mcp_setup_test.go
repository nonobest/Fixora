package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPSetupAWSProfileIsPassedToClaudeHost(t *testing.T) {
	t.Setenv("PATH", "/opt/homebrew/bin:/usr/bin")
	opts, err := parseMCPSetupOptions([]string{"--aws-profile", "fixora", "--context", "fixora-test"})
	if err != nil {
		t.Fatal(err)
	}
	args := mcpHostArgs(opts, "/usr/local/bin/kubectl-fixora")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--env AWS_PROFILE=fixora") || !strings.Contains(joined, "--env PATH=/opt/homebrew/bin:/usr/bin") {
		t.Fatalf("host args do not pass AWS profile and executable path: %v", args)
	}
	if strings.Contains(joined, "AWS_ACCESS_KEY_ID") || strings.Contains(joined, "AWS_SECRET_ACCESS_KEY") {
		t.Fatalf("host args must not embed AWS credentials: %v", args)
	}
}

func TestAppendCodexMCPConfigReplacesFixoraAndKeepsOtherServers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	initial := "[mcp_servers.fixora]\ncommand = \"old-binary\"\nargs = [\"serve\"]\n\n[mcp_servers.fixora.env]\nAWS_PROFILE = \"old\"\n\n[mcp_servers.other]\ncommand = \"other-binary\"\n"
	if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	entry, err := codexMCPEntryTOML("new-binary", []string{"serve", "--mcp", "-A"}, map[string]string{"AWS_PROFILE": "fixora"})
	if err != nil {
		t.Fatal(err)
	}
	if err := appendCodexMCPConfig(path, entry); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(updated)
	if strings.Contains(text, "old-binary") || strings.Contains(text, `AWS_PROFILE = "old"`) {
		t.Fatalf("old Fixora entry was not replaced: %s", text)
	}
	if !strings.Contains(text, `command = "new-binary"`) || !strings.Contains(text, `[mcp_servers.other]`) || !strings.Contains(text, `command = "other-binary"`) {
		t.Fatalf("replacement lost the new Fixora entry or unrelated MCP server: %s", text)
	}
}

func TestMCPSetupAWSProfileIsPassedToCodexHost(t *testing.T) {
	entry, err := codexMCPEntryTOML("/usr/local/bin/kubectl-fixora", []string{"serve", "--mcp", "-A"}, map[string]string{"AWS_PROFILE": "fixora", "KUBECONFIG": "/home/user/.kube/config", "PATH": "/usr/bin"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(entry, "[mcp_servers.fixora.env]\nAWS_PROFILE = \"fixora\"") || !strings.Contains(entry, "KUBECONFIG = \"/home/user/.kube/config\"") || !strings.Contains(entry, "PATH = \"/usr/bin\"") {
		t.Fatalf("Codex entry missing environment selectors: %s", entry)
	}
	if strings.Contains(entry, "AWS_SECRET_ACCESS_KEY") {
		t.Fatalf("Codex entry must not include AWS credentials: %s", entry)
	}
}

func TestMCPSetupAWSProfileIsPassedToAntigravityHost(t *testing.T) {
	t.Setenv("AZURE_CONFIG_DIR", "/home/user/.azure")
	entry := antigravityMCPEntry(mcpSetupOptions{kubeconfig: "/home/user/.kube/aks", awsProfile: "fixora"}, "/usr/local/bin/kubectl-fixora")
	encoded, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"AWS_PROFILE":"fixora"`) || !strings.Contains(string(encoded), `"KUBECONFIG":"/home/user/.kube/aks"`) || !strings.Contains(string(encoded), `"AZURE_CONFIG_DIR":"/home/user/.azure"`) {
		t.Fatalf("Antigravity entry missing cloud and kubeconfig selectors: %s", encoded)
	}
	if strings.Contains(string(encoded), "AWS_SECRET_ACCESS_KEY") {
		t.Fatalf("Antigravity entry must not include AWS credentials: %s", encoded)
	}
}
