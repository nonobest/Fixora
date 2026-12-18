package infer

import (
	"context"
	"encoding/json"
	"reflect"
	"regexp"
	"strings"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/kube"
)

func init() { register(readinessPathInferrer{}) }

type readinessPathInferrer struct{}

func (readinessPathInferrer) Name() string            { return "readiness-path" }
func (readinessPathInferrer) Handles(p fix.Plan) bool { return p.Strategy == "probe" }

// Match a deliberately narrow Python HTTP handler contract. An arbitrary
// occurrence of a path in code or logs does not establish a healthy endpoint.
var pythonHealthHandler = regexp.MustCompile(`self\.send_response\(200\s+if\s+self\.path\s*==\s*['"](/[A-Za-z0-9_./-]*)['"]\s+else\s+404\)`)

func (readinessPathInferrer) Infer(ctx context.Context, r kubeReader, f analyzer.Finding, _ fix.Plan) (Result, bool, error) {
	if r == nil || f.Status != "ProbeFailure" || f.PodName == "" || f.ResourceName == "" ||
		EvidenceValue(f, "Probe kind") != "readiness" || EvidenceValue(f, "Probe handler") != "httpGet" {
		return Result{}, false, nil
	}
	name := ContainerName(f)
	if name == "" {
		return Result{}, false, nil
	}
	pod, err := r.GetPod(ctx, f.Namespace, f.PodName)
	if err != nil || pod.Metadata.Name != f.PodName || pod.Metadata.Namespace != f.Namespace {
		return Result{}, false, err
	}
	owner, err := kube.ResolveWorkloadOwner(ctx, r, pod)
	if err != nil || owner.Kind != f.ResourceKind || owner.Name != f.ResourceName || (f.ResourceUID != "" && owner.UID != f.ResourceUID) {
		return Result{}, false, nil
	}
	var selected *kube.Container
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == name {
			if selected != nil {
				return Result{}, false, nil
			}
			selected = &pod.Spec.Containers[i]
		}
	}
	if selected == nil || len(selected.ReadinessProbe) == 0 {
		return Result{}, false, nil
	}
	handler, _ := selected.ReadinessProbe["httpGet"].(map[string]any)
	oldPath, _ := handler["path"].(string)
	if oldPath == "" || handler["host"] != nil {
		return Result{}, false, nil
	}
	failed := false
	for _, e := range f.Evidence {
		if strings.HasPrefix(e.Label, "Event Unhealthy") && strings.Contains(e.Value, "Readiness probe failed:") && strings.Contains(e.Value, "404") {
			failed = true
		}
	}
	if !failed {
		return Result{}, false, nil
	}
	tokens := append(append([]string{}, selected.Command...), selected.Args...)
	if len(tokens) != 4 || (tokens[0] != "python" && tokens[0] != "python3") || tokens[1] != "-u" || tokens[2] != "-c" {
		return Result{}, false, nil
	}
	matches := pythonHealthHandler.FindAllStringSubmatch(tokens[3], -1)
	if len(matches) != 1 || matches[0][1] == oldPath || !fix.ValidProbePath(matches[0][1]) {
		return Result{}, false, nil
	}
	// Bind the observed command and probe to the owning template.
	spec, ok := kube.WorkloadPodSpec(owner.Object)
	if !ok {
		return Result{}, false, nil
	}
	var template struct {
		Containers []kube.Container `json:"containers"`
	}
	raw, err := json.Marshal(spec)
	if err != nil || json.Unmarshal(raw, &template) != nil {
		return Result{}, false, nil
	}
	matched := 0
	for _, c := range template.Containers {
		if c.Name == name && c.Image == selected.Image && reflect.DeepEqual(c.Command, selected.Command) &&
			reflect.DeepEqual(c.Args, selected.Args) && reflect.DeepEqual(c.ReadinessProbe, selected.ReadinessProbe) {
			matched++
		}
	}
	if matched != 1 {
		return Result{}, false, nil
	}
	return Result{ReadinessPath: &fix.ReadinessPath{Container: name, Path: matches[0][1]},
		Guardrail: "inferred-readiness-handler",
		Warning:   "The workload's Python handler explicitly returns HTTP 200 for the proposed path and 404 otherwise. Verify the candidate before delivery."}, true, nil
}
