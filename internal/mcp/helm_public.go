package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fixora/kubectl-fixora/internal/ai"
	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/repo"
	"github.com/fixora/kubectl-fixora/internal/shadow"
	"k8s.io/apimachinery/pkg/util/validation"
)

type PublicHelmInput struct {
	Resource     string `json:"resource" jsonschema:"Kubernetes kind/name of the failing Helm workload"`
	Namespace    string `json:"namespace,omitempty" jsonschema:"Namespace within the configured MCP scope"`
	Chart        string `json:"chart,omitempty" jsonschema:"Exact public chart name if the workload label does not identify it"`
	Version      string `json:"version,omitempty" jsonschema:"Exact chart version, defaults to the workload's Helm chart label"`
	Release      string `json:"release,omitempty" jsonschema:"Helm release name when the workload does not identify it"`
	Repository   string `json:"repository,omitempty" jsonschema:"Public HTTPS Helm repository or oci:// registry path. If omitted, search Artifact Hub by chart name."`
	DefaultsOnly bool   `json:"defaultsOnly,omitempty" jsonschema:"Skip reading installed Helm release values and compare with published chart defaults only."`
	SkipAI       bool   `json:"skipAI,omitempty" jsonschema:"Skip the configured AI recommendation."`
}

func (s Server) ComparePublicHelm(ctx context.Context, input PublicHelmInput) (any, error) {
	if err := allowResourceRef(input.Resource); err != nil {
		return nil, err
	}
	if input.Namespace == "" && s.AnalyzerOpt.AllNS {
		namespace, err := publicHelmNamespace(ctx, s.reader(), input.Resource)
		if err != nil {
			return nil, err
		}
		input.Namespace = namespace
	}
	args := map[string]any{"resource": input.Resource, "namespace": input.Namespace}
	a, err := s.repairAnalyzerForArgs(args, s.reader())
	if err != nil {
		return nil, err
	}
	f, err := a.AnalyzeResource(ctx, input.Resource)
	if err != nil {
		return nil, err
	}
	// AnalyzeResource resolves a Pod to its owning workload. Compare the
	// controller's template and Helm metadata, including for Pod requests.
	if f.ResourceKind == "" || f.ResourceName == "" {
		return nil, errors.New("the workload owner could not be identified")
	}
	live, err := s.reader().GetResource(ctx, f.Namespace, f.ResourceKind+"/"+f.ResourceName)
	if err != nil {
		return nil, err
	}
	name, version, ok := repo.ParsePublicChartLabel(f.GitOps.HelmChart)
	if input.Chart != "" {
		name = input.Chart
	}
	if input.Version != "" {
		version = input.Version
	}
	if name == "" || version == "" || (!ok && (input.Chart == "" || input.Version == "")) {
		return nil, errors.New("chart name and exact version could not be inferred; provide chart and version")
	}
	if input.Release != "" {
		meta, _ := live["metadata"].(map[string]any)
		annotations, _ := meta["annotations"].(map[string]any)
		if declared, _ := annotations["meta.helm.sh/release-name"].(string); declared != "" && declared != input.Release {
			return nil, errors.New("requested release differs from the workload release identity")
		}
		f.GitOps.HelmRelease = input.Release
	}
	if f.GitOps.HelmRelease == "" {
		return nil, errors.New("Helm release identity is missing; cannot render a comparable chart")
	}
	client := repo.NewPublicChartClient()
	refs := []repo.PublicChartReference{}
	provenance := "operator-selected repository"
	if input.Repository != "" {
		refs = append(refs, repo.PublicChartReference{Name: name, Version: version, Repository: input.Repository})
	} else {
		if ref, ok := s.fluxPublicChart(ctx, f, live, name, version); ok {
			refs = append(refs, ref)
			provenance = "same-namespace Flux HelmRepository"
		} else {
			provenance = "Artifact Hub candidate; publisher identity is unverified"
			refs, err = client.Discover(ctx, name, version)
			if err != nil {
				return nil, err
			}
		}
	}
	if len(refs) == 0 {
		return map[string]any{"status": "source-unknown", "message": "No matching public chart repository was found. Provide the chart repository URL.", "resource": input.Resource, "namespace": f.Namespace}, nil
	}
	if len(refs) > 1 {
		return map[string]any{"status": "source-ambiguous", "candidates": refs, "message": "Select the repository that published this release and repeat with repository. Chart labels do not identify the publisher."}, nil
	}
	// Search results cannot establish publisher identity. Keep installed
	// release values local to explicitly selected or Flux-identified sources.
	defaultsOnly := input.DefaultsOnly || strings.HasPrefix(provenance, "Artifact Hub")
	comparison, err := client.Compare(ctx, refs[0], f, live, s.Kubectl.Context, defaultsOnly)
	if err != nil {
		return map[string]any{"status": "comparison-unavailable", "chart": name, "version": version, "reason": err.Error()}, nil
	}
	result := map[string]any{"status": "compared", "resource": f.ResourceKind + "/" + f.ResourceName, "namespace": f.Namespace, "finding": f.Status, "sourceProvenance": provenance, "comparison": comparison, "changesApplied": false}
	if defaultsOnly && !input.DefaultsOnly {
		result["sourceNote"] = "Select the correct repository explicitly to compare installed release values. Artifact Hub publisher identity is unverified."
	}
	if comparison.SuggestedPatch != "" {
		strategy := publicPatchStrategy(comparison)
		if strategy == "" || shadow.ValidateCandidatePatch(comparison.SuggestedPatch, strategy, f.ResourceKind+"/"+f.ResourceName, f.Namespace) != nil {
			comparison.SuggestedPatch = ""
			comparison.SuggestedPatchSource = ""
			result["comparison"] = comparison
		}
	}
	// The model sees the bounded comparison and redacted finding, not the chart or values files.
	if !input.SkipAI {
		clientAI, err := ai.NewFromEnv()
		if err != nil {
			return result, nil
		}
		redacted := analyzer.RedactFindingForAI(f)
		differences := comparison.Differences
		if comparison.SuggestedPatchSource == "chart-defaults" || (comparison.SuggestedPatchSource == "" && comparison.ReviewPatchSource == "chart-defaults") {
			differences = comparison.DefaultDifferences
		}
		for _, d := range differences {
			if d.RelatedToFailure && len(redacted.Evidence) < 40 {
				redacted.Evidence = append(redacted.Evidence, analyzer.Evidence{Label: "Published Helm chart comparison: " + d.Field, Value: fmt.Sprintf("live=%v; chart=%v", d.Live, d.Chart)})
			}
		}
		aiCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		if answer, err := clientAI.Explain(aiCtx, redacted); err == nil && answer != nil && !answer.Unstructured {
			result["aiRecommendation"] = answer.RecommendedFix
		}
	}
	return result, nil
}

// A bare resource name can be resolved across an all-namespace MCP scope only
// when it identifies one workload. Never silently choose between namespaces.
func publicHelmNamespace(ctx context.Context, reader kube.Reader, resource string) (string, error) {
	kind, name, _ := strings.Cut(resource, "/")
	items, err := reader.GetResourceItems(ctx, "", true, kind)
	if err != nil {
		return "", fmt.Errorf("cannot resolve workload namespace: %w", err)
	}
	namespaces := map[string]bool{}
	for _, item := range items {
		meta, _ := item["metadata"].(map[string]any)
		itemName, _ := meta["name"].(string)
		namespace, _ := meta["namespace"].(string)
		if itemName == name && len(validation.IsDNS1123Label(namespace)) == 0 {
			namespaces[namespace] = true
		}
	}
	if len(namespaces) != 1 {
		return "", fmt.Errorf("found %d namespaces for %s; provide the namespace explicitly", len(namespaces), resource)
	}
	for namespace := range namespaces {
		return namespace, nil
	}
	return "", errors.New("workload namespace could not be resolved")
}

func publicPatchStrategy(c repo.PublicChartComparison) string {
	strategies := map[string]bool{}
	differences := c.Differences
	if c.SuggestedPatchSource == "chart-defaults" {
		differences = c.DefaultDifferences
	}
	for _, d := range differences {
		if !d.RelatedToFailure {
			continue
		}
		switch {
		case strings.HasSuffix(d.Field, "Probe"):
			strategies["probe"] = true
		case strings.HasSuffix(d.Field, ".image"):
			strategies["image"] = true
		case strings.HasSuffix(d.Field, ".resources"):
			strategies["resources"] = true
		}
	}
	if len(strategies) != 1 {
		return ""
	}
	for s := range strategies {
		return s
	}
	return ""
}

// Flux references can identify the source without publishing cluster details to search.
// Only same-namespace references are followed within the server's configured scope.
func (s Server) fluxPublicChart(ctx context.Context, f analyzer.Finding, live map[string]any, name, version string) (repo.PublicChartReference, bool) {
	ref := repo.PublicChartReference{Name: name, Version: version}
	meta, _ := live["metadata"].(map[string]any)
	labels, _ := meta["labels"].(map[string]any)
	releaseName, _ := labels["helm.toolkit.fluxcd.io/name"].(string)
	releaseNS, _ := labels["helm.toolkit.fluxcd.io/namespace"].(string)
	if len(validation.IsDNS1123Subdomain(releaseName)) != 0 || (releaseNS != "" && releaseNS != f.Namespace) {
		return ref, false
	}
	hr, err := s.reader().GetResource(ctx, f.Namespace, "helmrelease.helm.toolkit.fluxcd.io/"+releaseName)
	if err != nil {
		return ref, false
	}
	spec, _ := hr["spec"].(map[string]any)
	chart, _ := spec["chart"].(map[string]any)
	cs, _ := chart["spec"].(map[string]any)
	source, _ := cs["sourceRef"].(map[string]any)
	if source == nil || (source["namespace"] != nil && source["namespace"] != "" && source["namespace"] != f.Namespace) {
		return ref, false
	}
	kind, _ := source["kind"].(string)
	sourceName, _ := source["name"].(string)
	chartName, _ := cs["chart"].(string)
	if len(validation.IsDNS1123Subdomain(sourceName)) != 0 || kind != "HelmRepository" || chartName != name {
		return ref, false
	}
	repoObj, err := s.reader().GetResource(ctx, f.Namespace, "helmrepository.source.toolkit.fluxcd.io/"+sourceName)
	if err != nil {
		return ref, false
	}
	rspec, _ := repoObj["spec"].(map[string]any)
	ref.Repository, _ = rspec["url"].(string)
	return ref, strings.HasPrefix(ref.Repository, "https://") || strings.HasPrefix(ref.Repository, "oci://")
}
