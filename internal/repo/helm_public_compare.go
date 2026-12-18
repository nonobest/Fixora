package repo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/redact"
	"gopkg.in/yaml.v3"
	"k8s.io/apimachinery/pkg/util/validation"
)

type ChartFieldDifference struct {
	Field            string `json:"field"`
	Live             any    `json:"live"`
	Chart            any    `json:"chart"`
	RelatedToFailure bool   `json:"relatedToFailure"`
}

type PublicChartComparison struct {
	Reference            PublicChartReference   `json:"reference"`
	ArchiveSHA256        string                 `json:"archiveSHA256"`
	ValuesSource         string                 `json:"valuesSource"`
	Differences          []ChartFieldDifference `json:"differences"`
	DefaultDifferences   []ChartFieldDifference `json:"defaultDifferences,omitempty"`
	Suggestions          []string               `json:"suggestions"`
	SuggestedPatch       string                 `json:"suggestedPatch,omitempty"`
	SuggestedPatchSource string                 `json:"suggestedPatchSource,omitempty"`
	ReviewPatch          string                 `json:"reviewPatch,omitempty"`
	ReviewPatchSource    string                 `json:"reviewPatchSource,omitempty"`
	ValuesKeyHints       []PublicValuesKeyHint  `json:"valuesKeyHints,omitempty"`
	Limitations          []string               `json:"limitations"`
}

// PublicValuesKeyHint is a template reference, not a certified values edit.
type PublicValuesKeyHint struct {
	Field      string   `json:"field"`
	Template   string   `json:"template"`
	Candidates []string `json:"candidates"`
}

// Compare renders the exact published version using release values when available.
// It returns a narrow, redacted projection of the target, never the chart's Secrets.
func (c *PublicChartClient) Compare(ctx context.Context, ref PublicChartReference, finding analyzer.Finding, live map[string]any, kubeContext string, defaultsOnly bool) (PublicChartComparison, error) {
	out := PublicChartComparison{Reference: ref, Differences: []ChartFieldDifference{}, Suggestions: []string{}, ValuesSource: "chart-defaults", Limitations: []string{"Published charts may differ from local chart changes and cluster capabilities. Differences are suggestions for review and require source and runtime validation."}}
	dir, err := os.MkdirTemp("", "fixora-public-chart-*")
	if err != nil {
		return out, err
	}
	defer os.RemoveAll(dir)
	chart, digest, err := c.Download(ctx, ref, dir)
	if err != nil {
		return out, err
	}
	out.ArchiveSHA256 = digest
	valuesPath := ""
	if !defaultsOnly {
		valuesPath = publicReleaseValues(ctx, dir, finding.GitOps.HelmRelease, finding.Namespace, kubeContext)
		if valuesPath != "" {
			out.ValuesSource = "installed-release-values"
		}
	}
	if valuesPath == "" {
		out.Limitations = append(out.Limitations, "Only chart defaults were available. Release values and overrides may differ.")
	}
	rendered, err := renderPublicChart(ctx, chart, finding.GitOps.HelmRelease, finding.Namespace, valuesPath)
	if err != nil {
		return out, err
	}
	baseline, err := publicChartTarget(rendered, finding.ResourceKind, finding.ResourceName, finding.Namespace)
	if err != nil {
		return out, err
	}
	out, err = comparePublicWorkload(out, finding, live, baseline)
	if err != nil {
		return out, err
	}
	out.ValuesKeyHints = publicValuesKeyHints(rendered, chart, finding, out.Differences)
	if out.SuggestedPatch != "" {
		out.SuggestedPatchSource = out.ValuesSource
	}
	if out.ReviewPatch != "" {
		out.ReviewPatchSource = out.ValuesSource
	}
	if valuesPath != "" {
		// A bad release override can render identically to the live workload.
		// Compare defaults separately to surface potential chart-native alternatives.
		defaults, renderErr := renderPublicChart(ctx, chart, finding.GitOps.HelmRelease, finding.Namespace, "")
		if renderErr == nil {
			if target, targetErr := publicChartTarget(defaults, finding.ResourceKind, finding.ResourceName, finding.Namespace); targetErr == nil {
				if alternate, compareErr := comparePublicWorkload(PublicChartComparison{}, finding, live, target); compareErr == nil {
					out.DefaultDifferences = alternate.Differences
					if out.SuggestedPatch == "" {
						out.ValuesKeyHints = publicValuesKeyHints(defaults, chart, finding, alternate.Differences)
					}
					if out.SuggestedPatch == "" && len(alternate.Suggestions) > 0 && len(alternate.Differences) > 0 {
						out.Suggestions = append(out.Suggestions, alternate.Suggestions...)
					}
					if out.SuggestedPatch == "" && alternate.SuggestedPatch != "" {
						out.SuggestedPatch = alternate.SuggestedPatch
						out.SuggestedPatchSource = "chart-defaults"
						if len(out.Differences) == 0 {
							out.Suggestions = nil
						}
						out.Suggestions = append(out.Suggestions, "The published defaults suggest an alternative to the installed values. Confirm the intended release override before using this patch.")
					}
					if out.ReviewPatch == "" && alternate.ReviewPatch != "" {
						out.ReviewPatch = alternate.ReviewPatch
						out.ReviewPatchSource = "chart-defaults"
						out.Suggestions = append(out.Suggestions, "Published endpoint values differ from the installed configuration. Confirm the intended dependency before editing release values.")
					}
				}
			}
		}
	}
	return out, nil
}

func publicValuesKeyHints(rendered []byte, chart string, f analyzer.Finding, differences []ChartFieldDifference) []PublicValuesKeyHint {
	var source string
	for _, doc := range strings.Split(string(rendered), "\n---\n") {
		if !strings.Contains(doc, "# Source: ") || !strings.Contains(doc, f.ResourceName) {
			continue
		}
		if _, err := publicChartTarget([]byte(doc), f.ResourceKind, f.ResourceName, f.Namespace); err != nil {
			continue
		}
		for _, line := range strings.Split(doc, "\n") {
			if strings.HasPrefix(line, "# Source: ") {
				source = strings.TrimPrefix(line, "# Source: ")
				break
			}
		}
		break
	}
	_, relative, ok := strings.Cut(source, "/")
	if !ok || relative == "" || filepath.IsAbs(relative) {
		return nil
	}
	clean := filepath.Clean(filepath.FromSlash(relative))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(chart, clean))
	if err != nil || len(data) > helmValuesLimit {
		return nil
	}
	var hints []PublicValuesKeyHint
	for _, d := range differences {
		if !d.RelatedToFailure {
			continue
		}
		field := d.Field[strings.LastIndexByte(d.Field, '.')+1:]
		keys, _ := templateLineForField(string(data), field)
		if strings.HasSuffix(field, "Probe") {
			if delta, ok := publicProbeDelta(d.Chart, d.Live).(map[string]any); ok {
				for _, handler := range delta {
					if fields, ok := handler.(map[string]any); ok {
						for leaf := range fields {
							refs, _ := templateLineForField(string(data), leaf)
							keys = append(keys, refs...)
						}
					}
				}
			}
		}
		seen := map[string]bool{}
		candidates := []string{}
		for _, key := range keys {
			if !sensitiveHelmPointer(key) && !seen[key] {
				seen[key] = true
				candidates = append(candidates, key)
			}
		}
		sort.Strings(candidates)
		if len(candidates) != 0 {
			hints = append(hints, PublicValuesKeyHint{Field: d.Field, Template: source, Candidates: candidates})
		}
	}
	return hints
}

// Public charts are rendered for inspection only. Random values and lookup calls
// can differ from a deployed release, so this renderer is never used to certify
// a source edit. Validate schemas and bundled dependencies before invoking Helm.
func renderPublicChart(ctx context.Context, chart, release, namespace, valuesPath string) ([]byte, error) {
	if len(release) > 53 || len(validation.IsDNS1123Subdomain(release)) != 0 || len(validation.IsDNS1123Label(namespace)) != 0 {
		return nil, errors.New("valid Helm release and namespace are required")
	}
	err := filepath.WalkDir(chart, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.Type()&os.ModeSymlink != 0 {
			return errors.New("unsafe public chart tree")
		}
		if entry.IsDir() {
			return nil
		}
		if strings.Contains(filepath.ToSlash(path), "/templates/") {
			return nil
		}
		if !strings.HasSuffix(path, ".tgz") && !strings.HasSuffix(path, "schema.json") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return errors.New("public chart input is unreadable")
		}
		if strings.HasSuffix(path, ".tgz") {
			return validateHelmArchiveMode(data, true)
		}
		return validateHelmSourceFile(path, data)
	})
	if err != nil {
		return nil, fmt.Errorf("public chart input validation failed: %w", err)
	}
	helm, err := exec.LookPath("helm")
	if err != nil {
		return nil, errors.New("helm is required for public chart comparison")
	}
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := []string{"template", release, chart, "--namespace", namespace, "--is-upgrade"}
	if valuesPath != "" {
		args = append(args, "--values", valuesPath)
	}
	cmd := exec.CommandContext(bounded, helm, args...)
	out, stderr := &limitedHelmBuffer{}, &limitedHelmBuffer{}
	cmd.Stdout, cmd.Stderr = out, stderr
	if err := cmd.Run(); err != nil || out.exceeded || stderr.exceeded {
		return nil, errors.New("public chart render failed or exceeded limits")
	}
	return out.Bytes(), nil
}

// Release values stay on the local machine in a private temporary directory.
// Missing Helm release storage or RBAC access falls back to chart defaults.
func publicReleaseValues(ctx context.Context, dir, release, namespace, kubeContext string) string {
	if len(release) > 53 || len(validation.IsDNS1123Subdomain(release)) != 0 || len(validation.IsDNS1123Label(namespace)) != 0 {
		return ""
	}
	helm, err := exec.LookPath("helm")
	if err != nil {
		return ""
	}
	args := []string{"get", "values", release, "--namespace", namespace, "--output", "yaml"}
	if kubeContext != "" {
		args = append(args, "--kube-context", kubeContext)
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, helm, args...)
	out := &limitedHelmBuffer{}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil || out.exceeded || out.Len() > helmValuesLimit {
		return ""
	}
	var values map[string]any
	if yaml.Unmarshal(out.Bytes(), &values) != nil || len(values) == 0 {
		return ""
	}
	path := filepath.Join(dir, "release-values.yaml")
	if os.WriteFile(path, out.Bytes(), 0600) != nil {
		return ""
	}
	return path
}

func publicChartTarget(data []byte, kind, name, namespace string) (map[string]any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var found map[string]any
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("invalid chart render")
		}
		if len(node.Content) == 0 || node.Content[0].Tag == "!!null" {
			continue
		}
		if err = checkHelmNode(&node); err != nil {
			return nil, err
		}
		var obj map[string]any
		if node.Decode(&obj) != nil {
			continue
		}
		meta, _ := obj["metadata"].(map[string]any)
		ns := stringField(meta, "namespace")
		if ns == "" {
			ns = namespace
		}
		if strings.EqualFold(stringField(obj, "kind"), kind) && stringField(meta, "name") == name && ns == namespace {
			if found != nil {
				return nil, errors.New("chart renders duplicate target")
			}
			found = obj
		}
	}
	if found == nil {
		return nil, errors.New("exact workload identity was not found in the public chart")
	}
	return found, nil
}

func comparePublicWorkload(out PublicChartComparison, f analyzer.Finding, live, baseline map[string]any) (PublicChartComparison, error) {
	meta, _ := live["metadata"].(map[string]any)
	if !strings.EqualFold(stringField(live, "kind"), f.ResourceKind) || stringField(meta, "name") != f.ResourceName || stringField(meta, "namespace") != f.Namespace {
		return out, errors.New("live workload identity differs from the finding")
	}
	liveSpec, ok := kube.WorkloadPodSpec(live)
	if !ok {
		return out, errors.New("public comparison requires a supported workload")
	}
	baseSpec, ok := kube.WorkloadPodSpec(baseline)
	if !ok {
		return out, errors.New("chart target has no supported Pod template")
	}
	status := strings.ToLower(f.Status + " " + f.Summary)
	for _, evidence := range f.Evidence {
		status += " " + strings.ToLower(evidence.Label+" "+evidence.Value)
	}
	for _, log := range f.Logs {
		status += " " + strings.ToLower(log.Text)
	}
	podChanges := map[string]any{}
	reviewChanges := map[string]any{}
	for _, section := range []string{"containers", "initContainers"} {
		current := map[string]map[string]any{}
		for _, raw := range publicSlice(liveSpec[section]) {
			c, _ := raw.(map[string]any)
			current[stringField(c, "name")] = c
		}
		changes := []any{}
		for _, raw := range publicSlice(baseSpec[section]) {
			c, _ := raw.(map[string]any)
			name := stringField(c, "name")
			lc, exists := current[name]
			if name == "" || !exists {
				continue
			}
			change := map[string]any{"name": name}
			for _, field := range []string{"image", "resources", "readinessProbe", "livenessProbe", "startupProbe"} {
				want, exists := c[field]
				if !exists || want == nil {
					continue
				}
				actual := lc[field]
				if publicSubsetEqual(want, actual) {
					continue
				}
				related := publicFailureMatches(status, field)
				out.Differences = append(out.Differences, ChartFieldDifference{Field: section + "." + name + "." + field, Live: publicSafeValue(actual), Chart: publicSafeValue(want), RelatedToFailure: related})
				// A chart may put credentials in probe headers or command arguments.
				// Such fields can be compared in the report but never copied into a patch.
				candidate := want
				if strings.HasSuffix(field, "Probe") {
					candidate = publicProbeDelta(want, actual)
				}
				if related && candidate != nil && reflect.DeepEqual(candidate, publicSafeValue(candidate)) && publicPatchFieldAllowed(field, candidate) {
					change[field] = candidate
					out.Suggestions = append(out.Suggestions, "Review "+section+"."+name+"."+field+" against the published chart and update the release values if the chart setting is intended.")
				}
			}
			// Compare only endpoint settings and ConfigMap references. Secret
			// references and arbitrary environment literals are never reported.
			currentEnv := publicEnvFields(lc["env"])
			envChanges := []any{}
			for key, wanted := range publicEnvFields(c["env"]) {
				actual := currentEnv[key]
				if publicSubsetEqual(wanted, actual) {
					continue
				}
				related := publicEnvFailureMatches(status, key)
				out.Differences = append(out.Differences, ChartFieldDifference{Field: section + "." + name + ".env." + key, Live: actual, Chart: wanted, RelatedToFailure: related})
				if related {
					out.Suggestions = append(out.Suggestions, fmt.Sprintf("Review %s.%s.env.%s against the published setting %v and update the owning chart values if it is the intended dependency configuration.", section, name, key, wanted))
					_, wantLiteral := wanted.(string)
					_, actualLiteral := actual.(string)
					if wantLiteral && actualLiteral {
						envChanges = append(envChanges, map[string]any{"name": key, "value": wanted})
					}
				}
			}
			if len(envChanges) > 0 {
				sort.Slice(envChanges, func(i, j int) bool {
					return stringField(envChanges[i].(map[string]any), "name") < stringField(envChanges[j].(map[string]any), "name")
				})
				entries, _ := reviewChanges[section].([]any)
				reviewChanges[section] = append(entries, map[string]any{"name": name, "env": envChanges})
			}
			if len(change) > 1 {
				changes = append(changes, change)
			}
		}
		if len(changes) > 0 {
			podChanges[section] = changes
		}
	}
	sort.Slice(out.Differences, func(i, j int) bool { return out.Differences[i].Field < out.Differences[j].Field })
	sort.Strings(out.Suggestions)
	if len(podChanges) > 0 {
		patch, err := kube.WorkloadPatch(f.ResourceKind, f.ResourceName, f.Namespace, podChanges)
		if err == nil {
			raw, err := yaml.Marshal(patch)
			if err == nil {
				out.SuggestedPatch = string(raw)
			}
		}
	}
	if len(reviewChanges) > 0 {
		if patch, err := kube.WorkloadPatch(f.ResourceKind, f.ResourceName, f.Namespace, reviewChanges); err == nil {
			if raw, err := yaml.Marshal(patch); err == nil {
				out.ReviewPatch = string(raw)
			}
		}
	}
	if len(out.Differences) == 0 {
		out.Suggestions = append(out.Suggestions, "No differences were found in the compared image, resource, probe, or endpoint fields.")
	} else if len(out.Suggestions) == 0 {
		out.Suggestions = append(out.Suggestions, "The differences do not clearly match the reported failure. Inspect release values and events before choosing a repair.")
	}
	return out, nil
}

var publicEndpointName = regexp.MustCompile(`(?i)(^|_)(HOST|HOSTNAME|PORT|ADDRESS|SERVICE)$`)
var publicEndpointValue = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,253}$`)

func publicEnvFields(raw any) map[string]any {
	out := map[string]any{}
	for _, item := range publicSlice(raw) {
		env, _ := item.(map[string]any)
		name := stringField(env, "name")
		if !publicEndpointName.MatchString(name) || sensitiveHelmPointer(name) {
			continue
		}
		if value := stringField(env, "value"); publicEndpointValue.MatchString(value) {
			out[name] = value
			continue
		}
		source, _ := env["valueFrom"].(map[string]any)
		ref, _ := source["configMapKeyRef"].(map[string]any)
		cm, key := stringField(ref, "name"), stringField(ref, "key")
		if publicEndpointValue.MatchString(cm) && publicEndpointValue.MatchString(key) {
			out[name] = map[string]any{"configMap": cm, "key": key}
		}
	}
	return out
}

func publicEnvFailureMatches(status, name string) bool {
	return strings.Contains(status, strings.ToLower(name)) ||
		(strings.HasPrefix(strings.ToUpper(name), "DB_") &&
			(strings.Contains(status, "database") || strings.Contains(status, "postgres") || strings.Contains(status, "connection"))) ||
		(strings.Contains(status, "createcontainerconfigerror") && strings.Contains(status, "configmap"))
}

// Only propose handler fields that differ. Changing handler types needs an
// explicit removal of the old handler, which is left for source review.
func publicProbeDelta(want, actual any) any {
	w, wok := want.(map[string]any)
	a, aok := actual.(map[string]any)
	if !wok || !aok {
		return nil
	}
	for _, handler := range []string{"httpGet", "tcpSocket"} {
		wh, ok := w[handler].(map[string]any)
		if !ok {
			continue
		}
		ah, ok := a[handler].(map[string]any)
		if !ok {
			return nil
		}
		delta := map[string]any{}
		for _, key := range []string{"path", "port", "scheme"} {
			if value, exists := wh[key]; exists && !publicSubsetEqual(value, ah[key]) {
				delta[key] = value
			}
		}
		if len(delta) > 0 {
			return map[string]any{handler: delta}
		}
	}
	return nil
}

func publicSlice(v any) []any { a, _ := v.([]any); return a }
func publicSubsetEqual(want, actual any) bool {
	if m, ok := want.(map[string]any); ok {
		a, ok := actual.(map[string]any)
		if !ok {
			return false
		}
		for k, v := range m {
			if !publicSubsetEqual(v, a[k]) {
				return false
			}
		}
		return true
	}
	// JSON normalizes numeric representations from YAML and Kubernetes.
	a, _ := json.Marshal(want)
	b, _ := json.Marshal(actual)
	return bytes.Equal(a, b) || reflect.DeepEqual(want, actual)
}
func publicFailureMatches(status, field string) bool {
	switch field {
	case "readinessProbe":
		return strings.Contains(status, "readiness") || (strings.Contains(status, "probefailure") && !strings.Contains(status, "liveness") && !strings.Contains(status, "startup"))
	case "livenessProbe":
		return strings.Contains(status, "liveness")
	case "startupProbe":
		return strings.Contains(status, "startup")
	case "image":
		return strings.Contains(status, "imagepull") || strings.Contains(status, "errimagepull")
	case "resources":
		return strings.Contains(status, "oomkill")
	}
	return false
}

func publicPatchFieldAllowed(field string, value any) bool {
	if strings.HasSuffix(field, "Probe") {
		probe, ok := value.(map[string]any)
		if !ok {
			return false
		}
		for key, v := range probe {
			switch key {
			case "httpGet", "tcpSocket":
				handler, ok := v.(map[string]any)
				if !ok {
					return false
				}
				for k := range handler {
					if k != "path" && k != "port" && k != "scheme" {
						return false
					}
				}
			case "initialDelaySeconds", "timeoutSeconds", "periodSeconds", "successThreshold", "failureThreshold", "terminationGracePeriodSeconds":
			default:
				return false
			}
		}
	}
	return field == "image" || field == "resources" || strings.HasSuffix(field, "Probe")
}
func publicSafeValue(v any) any {
	// Only selected workload fields reach here. Remove credentials embedded in URLs
	// and any unexpected sensitive keys from arbitrary probe configuration.
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			lower := strings.ToLower(k)
			if strings.Contains(lower, "header") || strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "password") || lower == "exec" {
				out[k] = "[REDACTED]"
				continue
			}
			out[k] = publicSafeValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = publicSafeValue(e)
		}
		return out
	case string:
		return redact.KubernetesText(x)
	default:
		return v
	}
}
