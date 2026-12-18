package cli

import (
	"fmt"
	"io"

	"github.com/fixora/kubectl-fixora/internal/repo"
)

func printPublicHelmComparison(w io.Writer, result any) int {
	r, ok := result.(map[string]any)
	if !ok {
		fmt.Fprintln(w, "Helm comparison returned an unexpected result.")
		return 1
	}
	fmt.Fprintf(w, "Fixora · Helm comparison\nStatus: %v\n", r["status"])
	if r["resource"] != nil {
		fmt.Fprintf(w, "Workload: %v (%v)\n", r["resource"], r["namespace"])
	}
	if r["sourceProvenance"] != nil {
		fmt.Fprintf(w, "Source: %v\n", r["sourceProvenance"])
	}
	for _, key := range []string{"message", "reason", "sourceNote"} {
		if r[key] != nil {
			fmt.Fprintln(w, r[key])
		}
	}
	if refs, ok := r["candidates"].([]repo.PublicChartReference); ok {
		for _, ref := range refs {
			fmt.Fprintf(w, "- %s %s · %s\n", ref.Name, ref.Version, ref.Repository)
		}
	}
	c, ok := r["comparison"].(repo.PublicChartComparison)
	if !ok {
		return 1
	}
	fmt.Fprintf(w, "Chart: %s %s · %s\nValues: %s\nArchive SHA-256: %s\n", c.Reference.Name, c.Reference.Version, c.Reference.Repository, c.ValuesSource, c.ArchiveSHA256)
	for _, group := range []struct {
		label string
		diffs []repo.ChartFieldDifference
	}{{"Compared values", c.Differences}, {"Chart defaults", c.DefaultDifferences}} {
		if len(group.diffs) == 0 {
			continue
		}
		fmt.Fprintln(w, "\n"+group.label)
		for _, d := range group.diffs {
			fmt.Fprintf(w, "- %s\n  Live: %v\n  Chart: %v\n", d.Field, d.Live, d.Chart)
		}
	}
	for _, suggestion := range c.Suggestions {
		fmt.Fprintf(w, "Suggestion: %s\n", suggestion)
	}
	if c.SuggestedPatch != "" {
		fmt.Fprintf(w, "\nSuggested workload patch (%s, review only)\n%s\n", c.SuggestedPatchSource, c.SuggestedPatch)
	}
	if c.ReviewPatch != "" {
		fmt.Fprintf(w, "\nEndpoint proposal (%s, review only)\n%s\n", c.ReviewPatchSource, c.ReviewPatch)
	}
	if len(c.ValuesKeyHints) > 0 {
		fmt.Fprintln(w, "\nPossible chart values keys")
		for _, hint := range c.ValuesKeyHints {
			fmt.Fprintf(w, "- %s · %v (%s)\n", hint.Field, hint.Candidates, hint.Template)
		}
	}
	if r["aiRecommendation"] != nil {
		fmt.Fprintf(w, "AI recommendation: %v\n", r["aiRecommendation"])
	}
	for _, limitation := range c.Limitations {
		fmt.Fprintf(w, "Note: %s\n", limitation)
	}
	fmt.Fprintln(w, "No changes made.")
	return 0
}
