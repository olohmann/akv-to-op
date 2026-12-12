package cmd

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/olohmann/akv-to-op/internal/plan"
)

func status(c plan.Change) string {
	if c.Kind == plan.New && c.NewItem() {
		return "new item"
	}
	return c.Kind.String()
}

func printWarnings(w io.Writer, p plan.Plan) {
	for _, msg := range p.Warnings {
		fmt.Fprintf(w, "  WARNING: %s\n", msg)
	}
	if len(p.Warnings) > 0 {
		fmt.Fprintln(w)
	}
}

// printPlan prints one status line per secret, without any values.
func printPlan(w io.Writer, p plan.Plan) {
	for _, c := range p.Changes {
		fmt.Fprintf(w, "  %-40s → %-40s [%s]\n", c.Secret, c.Path(), status(c))
	}
	for _, a := range p.Archives {
		fmt.Fprintf(w, "  %-40s   %-40s [archive item]\n", "", a.Title)
	}
}

func printPlanSummary(w io.Writer, p plan.Plan) {
	fmt.Fprintf(w, "\nSummary: %d new, %d changed, %d unchanged, %d delete, %d archive\n",
		p.Count(plan.New), p.Count(plan.Changed), p.Count(plan.Unchanged), p.Count(plan.Delete), len(p.Archives))
}

func masked(v string) string {
	return fmt.Sprintf("******** (%d chars)", utf8.RuneCountInString(v))
}

func writeValue(w io.Writer, sign, v string) {
	for line := range strings.SplitSeq(v, "\n") {
		fmt.Fprintf(w, "      %s %s\n", sign, line)
	}
}

// printDiff prints a detailed, unified-diff-like view of every change.
// Unchanged fields are omitted. Values are masked unless reveal is set.
func printDiff(w io.Writer, p plan.Plan, reveal bool) {
	var shown int
	for _, c := range p.Changes {
		if c.Kind == plan.Unchanged {
			continue
		}
		shown++
		switch c.Kind {
		case plan.New:
			where := "new field"
			if c.NewItem() {
				where = "new field in new item"
			}
			fmt.Fprintf(w, "+ %s   (%s, from AKV %q)\n", c.Path(), where, c.Secret)
			if reveal {
				writeValue(w, "+", c.New)
			} else {
				fmt.Fprintf(w, "      value: %s\n", masked(c.New))
			}
		case plan.Changed:
			fmt.Fprintf(w, "~ %s   (from AKV %q)\n", c.Path(), c.Secret)
			if reveal {
				writeValue(w, "-", c.Old)
				writeValue(w, "+", c.New)
			} else {
				fmt.Fprintf(w, "      value: %s → %s\n", masked(c.Old), masked(c.New))
			}
		case plan.Delete:
			fmt.Fprintf(w, "- %s   (no AKV secret %q)\n", c.Path(), c.Secret)
			if reveal {
				writeValue(w, "-", c.Old)
			} else {
				fmt.Fprintf(w, "      value: %s\n", masked(c.Old))
			}
		}
	}
	for _, a := range p.Archives {
		shown++
		fmt.Fprintf(w, "- %s   (item left without synced fields; will be archived)\n", a.Title)
	}
	if shown == 0 {
		fmt.Fprintln(w, "No differences.")
	}
}

func printOutcomes(w, errW io.Writer, outcomes []Outcome) {
	for _, o := range outcomes {
		switch o.Status {
		case "error":
			fmt.Fprintf(errW, "  %-60s ✗ error: %v\n", o.Path, o.Err)
		case "unchanged":
			fmt.Fprintf(w, "  %-60s - unchanged\n", o.Path)
		default:
			fmt.Fprintf(w, "  %-60s ✓ %s\n", o.Path, o.Status)
		}
	}
}

func printResult(w io.Writer, r Result) {
	fmt.Fprintf(w, "\nSummary: %d created, %d updated, %d unchanged, %d deleted, %d archived, %d errors\n",
		r.Created, r.Updated, r.Unchanged, r.Deleted, r.Archived, r.Errors)
}
