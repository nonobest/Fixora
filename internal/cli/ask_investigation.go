package cli

import (
	"context"
	"strings"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/kube"
)

var allAskAnalyzerCategories = map[string]bool{
	"workload": true, "networking": true, "storage": true, "scheduling": true,
	"autoscaling": true, "policy": true, "security": true, "configuration": true,
	"operator": true, "rbac": true, "webhook": true,
}

func makeAskEvidenceExpander(reader kube.Reader, opts options) askEvidenceExpander {
	return func(ctx context.Context, target analyzer.Finding, requested []string) ([]analyzer.Finding, []string) {
		valid := make([]string, 0, len(requested))
		seen := map[string]bool{}
		for _, category := range requested {
			category = strings.ToLower(strings.TrimSpace(category))
			if allAskAnalyzerCategories[category] && !seen[category] {
				seen[category] = true
				valid = append(valid, category)
			}
		}
		if len(valid) == 0 {
			return nil, nil
		}
		scanOpts := opts
		namespace := target.Namespace
		if namespace == "cluster" {
			namespace = ""
			scanOpts.allNS = true
		}
		scanOpts.namespace = namespace
		report := analyzer.New(reader, askAnalyzerOptions(scanOpts, namespace, valid)).ScanReport(ctx)
		inventory, inventorySkipped := askInventoryFindings(ctx, reader, scanOpts, valid)
		findings := mergeAskInventoryFindings(report.Findings, inventory)
		coverage := make([]string, 0, len(report.Skipped)+len(inventorySkipped))
		for _, skipped := range report.Skipped {
			coverage = append(coverage, skipped.Name+": "+skipped.Reason)
		}
		for _, skipped := range inventorySkipped {
			coverage = append(coverage, skipped.Name+": "+skipped.Reason)
		}
		return findings, coverage
	}
}
