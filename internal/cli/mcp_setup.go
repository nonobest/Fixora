package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type mcpSetupOptions struct {
	scope      string
	context    string
	namespace  string
	awsProfile string
	kubeconfig string
	apply      bool
}

// runMCPSetup prints or applies a host-native Fixora MCP registration.
func runMCPSetup(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		printMCPSetupHelp(stdout)
		return 0
	}
	host := strings.ToLower(strings.TrimSpace(args[0]))
	if host != "claude-code" && host != "antigravity" && host != "codex" {
		fmt.Fprintf(stderr, "error: unsupported MCP host %q (choose claude-code, antigravity, or codex)\n", args[0])
		return 2
	}
	for _, arg := range args[1:] {
		if arg == "--help" || arg == "-h" || arg == "help" {
			printMCPSetupHelp(stdout)
			return 0
		}
	}
	opts, err := parseMCPSetupOptions(args[1:])
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	fixoraPath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "error: locate Fixora executable: %v\n", err)
		return 1
	}
	fixoraPath, err = filepath.Abs(fixoraPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: resolve Fixora executable path: %v\n", err)
		return 1
	}
	if host == "antigravity" {
		path, err := antigravityMCPConfigPath(opts.scope)
		if err != nil {
			fmt.Fprintf(stderr, "error: locate Antigravity MCP config: %v\n", err)
			return 1
		}
		entry := antigravityMCPEntry(opts, fixoraPath)
		if !opts.apply {
			encoded, err := json.MarshalIndent(map[string]any{"fixora": entry}, "", "  ")
			if err != nil {
				fmt.Fprintf(stderr, "error: encode Antigravity MCP config: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "Add Fixora to Antigravity (%s scope) in %s. Merge this entry under mcpServers:\n\n%s\n\nRun `agy mcp list` or open `/mcp` in Antigravity CLI to verify the connection.\n", opts.scope, path, encoded)
			fmt.Fprintln(stdout, "Repeat with --apply to merge the entry into the config file.")
			return 0
		}
		if err := writeAntigravityMCPConfig(path, entry); err != nil {
			fmt.Fprintf(stderr, "error: update Antigravity MCP config %s: %v\n", path, err)
			return 1
		}
		fmt.Fprintf(stdout, "Fixora MCP server added to Antigravity (%s scope) in %s.\n", opts.scope, path)
		return 0
	}
	if host == "codex" {
		path, err := codexMCPConfigPath(opts.scope)
		if err != nil {
			fmt.Fprintf(stderr, "error: locate Codex MCP config: %v\n", err)
			return 1
		}
		serveArgs := mcpServeArgs(opts)
		encoded, err := codexMCPEntryTOML(fixoraPath, serveArgs, mcpSetupEnvironment(opts))
		if err != nil {
			fmt.Fprintf(stderr, "error: encode Codex MCP config: %v\n", err)
			return 1
		}
		if !opts.apply {
			fmt.Fprintf(stdout, "Add Fixora to Codex %s config %s:\n\n%s\n", opts.scope, path, encoded)
			fmt.Fprintln(stdout, "Repeat with --apply to add this entry.")
			if opts.scope == "user" {
				fmt.Fprintln(stdout, "Codex and the ChatGPT desktop app share the user MCP configuration.")
			} else {
				fmt.Fprintln(stdout, "Codex loads project MCP configuration only for trusted projects.")
			}
			return 0
		}
		if err := appendCodexMCPConfig(path, encoded); err != nil {
			fmt.Fprintf(stderr, "error: update Codex MCP config %s: %v\n", path, err)
			return 1
		}
		fmt.Fprintf(stdout, "Fixora MCP server added to Codex %s config %s.\n", opts.scope, path)
		return 0
	}
	cliName := "claude"
	cliArgs := mcpHostArgs(opts, fixoraPath)
	if !opts.apply {
		fmt.Fprintf(stdout, "Add Fixora to %s (%s scope):\n\n  %s\n\nThis uses %s's own sign-in. Fixora does not receive or store its subscription credentials.\n", displayHost(host), opts.scope, shellCommand(cliName, cliArgs), displayHost(host))
		fmt.Fprintln(stdout, "Run this command to update the host configuration, or repeat with --apply.")
		return 0
	}
	path, err := exec.LookPath(cliName)
	if err != nil {
		fmt.Fprintf(stderr, "error: %s CLI was not found on PATH; install it or run this command after installing it:\n  %s\n", displayHost(host), shellCommand(cliName, cliArgs))
		return 1
	}
	cmd := exec.CommandContext(context.Background(), path, cliArgs...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if code := exitErr.ExitCode(); code >= 0 {
				return code
			}
			return 1
		}
		fmt.Fprintf(stderr, "error: could not configure %s MCP server: %v\n", displayHost(host), err)
		return 1
	}
	fmt.Fprintf(stdout, "Fixora MCP server added to %s (%s scope).\n", displayHost(host), opts.scope)
	return 0
}

func parseMCPSetupOptions(args []string) (mcpSetupOptions, error) {
	opts := mcpSetupOptions{scope: "user"}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--apply":
			opts.apply = true
		case "--scope":
			value, next, err := mcpOptionValue(args, i, arg)
			if err != nil {
				return opts, err
			}
			opts.scope, i = value, next
		case "--context":
			value, next, err := mcpOptionValue(args, i, arg)
			if err != nil {
				return opts, err
			}
			opts.context, i = value, next
		case "--namespace", "-n":
			value, next, err := mcpOptionValue(args, i, arg)
			if err != nil {
				return opts, err
			}
			opts.namespace, i = value, next
		case "--aws-profile":
			value, next, err := mcpOptionValue(args, i, arg)
			if err != nil {
				return opts, err
			}
			opts.awsProfile, i = value, next
		case "--kubeconfig":
			value, next, err := mcpOptionValue(args, i, arg)
			if err != nil {
				return opts, err
			}
			opts.kubeconfig, i = value, next
		case "--help", "-h":
			return opts, errors.New("help must be requested before selecting a host")
		default:
			return opts, fmt.Errorf("unknown option %q", arg)
		}
	}
	if opts.scope != "user" && opts.scope != "project" {
		return opts, fmt.Errorf("--scope must be user or project")
	}
	return opts, nil
}

func mcpOptionValue(args []string, index int, name string) (string, int, error) {
	if index+1 >= len(args) || strings.HasPrefix(args[index+1], "-") || strings.TrimSpace(args[index+1]) == "" {
		return "", index, fmt.Errorf("%s requires a value", name)
	}
	return args[index+1], index + 1, nil
}

func mcpHostArgs(opts mcpSetupOptions, fixoraPath string) []string {
	args := []string{"mcp", "add", "--transport", "stdio", "--scope", opts.scope}
	for _, name := range sortedEnvironmentNames(mcpSetupEnvironment(opts)) {
		args = append(args, "--env", name+"="+mcpSetupEnvironment(opts)[name])
	}
	args = append(args, "fixora", "--", fixoraPath)
	return append(args, mcpServeArgs(opts)...)
}

func mcpServeArgs(opts mcpSetupOptions) []string {
	serveArgs := []string{"serve", "--mcp"}
	if opts.context != "" {
		serveArgs = append(serveArgs, "--context", opts.context)
	}
	if opts.namespace != "" {
		serveArgs = append(serveArgs, "--namespace", opts.namespace)
	} else {
		serveArgs = append(serveArgs, "-A")
	}
	return serveArgs
}

func codexMCPHostArgs(fixoraPath string, serveArgs []string) []string {
	args := []string{"mcp", "add", "fixora", "--", fixoraPath}
	return append(args, serveArgs...)
}

func codexMCPConfigPath(scope string) (string, error) {
	if scope == "project" {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".codex", "config.toml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".codex", "config.toml"), nil
}

func codexMCPEntryTOML(fixoraPath string, args []string, env map[string]string) (string, error) {
	encodedArgs := make([]string, len(args))
	for i, arg := range args {
		encodedArgs[i] = strconv.Quote(arg)
	}
	entry := fmt.Sprintf("[mcp_servers.fixora]\ncommand = %s\nargs = [%s]\n", strconv.Quote(fixoraPath), strings.Join(encodedArgs, ", "))
	if len(env) > 0 {
		entry += "[mcp_servers.fixora.env]\n"
		for _, name := range sortedEnvironmentNames(env) {
			entry += fmt.Sprintf("%s = %s\n", name, strconv.Quote(env[name]))
		}
	}
	return entry, nil
}

// mcpSetupEnvironment passes local credential selectors and executable paths
// through to GUI-launched MCP hosts. It intentionally never copies short-lived
// AWS access keys or other credential values into a host configuration.
func mcpSetupEnvironment(opts mcpSetupOptions) map[string]string {
	env := map[string]string{}
	for _, name := range []string{
		"PATH", "KUBECONFIG", "AZURE_CONFIG_DIR", "CLOUDSDK_CONFIG",
		"AWS_PROFILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
		"AWS_REGION", "AWS_DEFAULT_REGION", "AWS_SDK_LOAD_CONFIG",
	} {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			env[name] = value
		}
	}
	if opts.awsProfile != "" {
		env["AWS_PROFILE"] = opts.awsProfile
	}
	if opts.kubeconfig != "" {
		env["KUBECONFIG"] = opts.kubeconfig
	}
	return env
}

func sortedEnvironmentNames(env map[string]string) []string {
	names := make([]string, 0, len(env))
	for name := range env {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func appendCodexMCPConfig(path, entry string) error {
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(data) > 0 {
		lines := strings.Split(string(data), "\n")
		kept := make([]string, 0, len(lines))
		dropSection := false
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
				dropSection = isCodexFixoraSection(trimmed)
			}
			if !dropSection {
				kept = append(kept, line)
			}
		}
		data = []byte(strings.Join(kept, "\n"))
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	if len(data) > 0 {
		data = append(data, '\n')
	}
	data = append(data, entry...)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	mode := os.FileMode(0600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.toml")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func isCodexFixoraSection(header string) bool {
	header = strings.TrimSpace(header)
	return header == "[mcp_servers.fixora]" ||
		header == `[mcp_servers."fixora"]` ||
		header == `["mcp_servers"."fixora"]` ||
		strings.HasPrefix(header, "[mcp_servers.fixora.") ||
		strings.HasPrefix(header, `[mcp_servers."fixora".`) ||
		strings.HasPrefix(header, `["mcp_servers"."fixora".`)
}

func antigravityMCPConfigPath(scope string) (string, error) {
	if scope == "project" {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".agents", "mcp_config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".gemini", "config", "mcp_config.json"), nil
}

func antigravityMCPEntry(opts mcpSetupOptions, fixoraPath string) map[string]any {
	args := []string{"serve", "--mcp"}
	if opts.context != "" {
		args = append(args, "--context", opts.context)
	}
	if opts.namespace != "" {
		args = append(args, "--namespace", opts.namespace)
	}
	entry := map[string]any{"command": fixoraPath, "args": args}
	if env := mcpSetupEnvironment(opts); len(env) > 0 {
		entry["env"] = env
	}
	return entry
}

func writeAntigravityMCPConfig(path string, entry map[string]any) error {
	config := map[string]any{}
	data, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &config); err != nil {
			return fmt.Errorf("parse existing JSON: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	servers, ok := config["mcpServers"].(map[string]any)
	if !ok {
		if _, exists := config["mcpServers"]; exists {
			return fmt.Errorf("existing mcpServers value must be a JSON object")
		}
		servers = map[string]any{}
		config["mcpServers"] = servers
	}
	servers["fixora"] = entry

	data, err = json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	mode := os.FileMode(0600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".mcp_config-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func shellCommand(command string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, shellQuote(command))
	for _, arg := range args {
		parts = append(parts, shellQuote(arg))
	}
	return strings.Join(parts, " ")
}

func shellQuote(value string) string {
	if value != "" && strings.IndexFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./:@%+=,-", r))
	}) == -1 {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func displayHost(host string) string {
	switch host {
	case "claude-code":
		return "Claude Code"
	case "codex":
		return "Codex"
	default:
		return "Antigravity"
	}
}

func printMCPSetupHelp(w io.Writer) {
	fmt.Fprintln(w, `Usage: kubectl fixora mcp setup <claude-code|antigravity|codex> [--scope user|project] [--context NAME] [-n NAMESPACE] [--kubeconfig PATH] [--aws-profile PROFILE] [--apply]

Print host-native setup instructions for Fixora's local MCP server. Setup only
prints by default; --apply updates the selected host's MCP configuration.
The host uses its own sign-in. Fixora never reads its subscription token.

Examples:
  kubectl fixora mcp setup claude-code --kubeconfig ~/.kube/config
  kubectl fixora mcp setup codex --aws-profile fixora --apply
  kubectl fixora mcp setup antigravity --context staging -n payments --apply
  kubectl fixora mcp setup codex --scope user --apply`)
}
