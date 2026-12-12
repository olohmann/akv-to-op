package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/olohmann/akv-to-op/internal/keyvault"
	"github.com/olohmann/akv-to-op/internal/onepassword"
	"github.com/olohmann/akv-to-op/internal/plan"
)

var (
	dryRun     bool
	diff       bool
	showValues bool
	mirror     bool
	force      bool
)

var syncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Sync secrets from Azure Key Vault to a 1Password vault",
	Long: `Sync every enabled secret of an Azure Key Vault into a 1Password vault.

A secret name is resolved against the existing 1Password items:
  1. it equals the name op-to-akv would give an existing field
     (item[-section]-label): that field is updated;
  2. it equals an item name: the item's credential/password/value field is updated;
  3. it starts with an existing item name and a dash: the rest becomes a
     new field in that item;
  4. otherwise a new Server item is created, split on the first dash
     (myapp-db-password → item "myapp", field "db-password").

Use "akv-to-op map" to see where each secret would go.`,
	RunE: runSync,
}

func init() {
	addTargetFlags(syncCmd)
	syncCmd.Flags().BoolVar(&dryRun, "dry-run", false, "List what would be synced without making changes")
	syncCmd.Flags().BoolVar(&diff, "diff", false, "Show a detailed diff of what would change (read-only, values masked)")
	syncCmd.Flags().BoolVar(&showValues, "show-values", false, "With --diff, print old and new secret values in clear text")
	syncCmd.Flags().BoolVar(&mirror, "mirror", false, "Delete 1Password fields (and archive emptied items) not present in Key Vault")
	syncCmd.Flags().BoolVar(&force, "force", false, "Apply changes without confirmation prompt")
}

// Result holds the counts from an apply run.
type Result struct {
	Created   int
	Updated   int
	Unchanged int
	Deleted   int
	Archived  int
	Errors    int
}

// Outcome is the result of applying a single change or archive.
type Outcome struct {
	Path   string
	Status string // "created", "updated", "unchanged", "deleted", "archived", "error"
	Err    error
}

// loadPlan reads both sides and computes the plan. Secrets skipped while
// reading Key Vault are reported as plan warnings.
func loadPlan(ctx context.Context, src keyvault.SecretSource, vault onepassword.Vault, mirrorMode bool) (plan.Plan, error) {
	secrets, skipped, err := src.ListSecrets(ctx)
	if err != nil {
		return plan.Plan{}, err
	}
	items, err := vault.ListItems(ctx)
	if err != nil {
		return plan.Plan{}, err
	}
	fmt.Printf("Found %d secrets, %d items\n\n", len(secrets), len(items))
	p := plan.Build(secrets, items, mirrorMode)
	p.Warnings = append(skipped, p.Warnings...)
	return p, nil
}

func runSync(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()

	if showValues && !diff {
		return errors.New("--show-values requires --diff")
	}
	resolvedVault, resolvedAKV, err := resolveTargets()
	if err != nil {
		return err
	}

	fmt.Printf("Source: Azure Key Vault %q\n", resolvedAKV)
	fmt.Printf("Target: 1Password vault %q\n", resolvedVault)
	if mirror {
		fmt.Println("Mode:   mirror (will delete extra 1Password fields)")
	}
	fmt.Println()

	akvClient, opClient, err := connect(ctx, resolvedVault, resolvedAKV)
	if err != nil {
		return err
	}

	p, err := loadPlan(ctx, akvClient, opClient, mirror)
	if err != nil {
		return err
	}
	printWarnings(os.Stderr, p)

	if diff || dryRun {
		if diff {
			printDiff(os.Stdout, p, showValues)
		} else {
			printPlan(os.Stdout, p)
		}
		printPlanSummary(os.Stdout, p)
		fmt.Println("Read-only mode — no changes made. Run without --diff/--dry-run to apply.")
		return nil
	}

	if !force {
		printPlan(os.Stdout, p)
		printPlanSummary(os.Stdout, p)
		if !p.HasChanges() {
			fmt.Println("\nNo changes to apply.")
			return nil
		}
		fmt.Print("\nApply these changes? [y/N]: ")
		if !confirmPrompt(os.Stdin) {
			fmt.Println("Aborted.")
			return nil
		}
		fmt.Println()
	}

	outcomes, result := Apply(ctx, opClient, p)
	printOutcomes(os.Stdout, os.Stderr, outcomes)
	printResult(os.Stdout, result)
	if result.Errors > 0 {
		return fmt.Errorf("%d change(s) failed", result.Errors)
	}
	return nil
}

// confirmPrompt reads a line from r and returns true only for "y" or "yes".
func confirmPrompt(r io.Reader) bool {
	scanner := bufio.NewScanner(r)
	if !scanner.Scan() {
		return false
	}
	answer := strings.TrimSpace(scanner.Text())
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")
}

// batch collects all changes that go into a single write of one item.
type batch struct {
	itemID  string
	title   string
	sets    []onepassword.FieldSet
	deletes []string
	changes []plan.Change
}

// Apply writes the plan to 1Password. Changes to the same item are combined
// into a single write; items scheduled for archiving are archived instead of
// having their fields removed one by one.
func Apply(ctx context.Context, vault onepassword.Vault, p plan.Plan) ([]Outcome, Result) {
	var outcomes []Outcome
	var result Result

	archiving := make(map[string]struct{}, len(p.Archives))
	for _, a := range p.Archives {
		archiving[a.ItemID] = struct{}{}
	}

	var batches []*batch
	byKey := make(map[string]*batch)
	for _, c := range p.Changes {
		if c.Kind == plan.Unchanged {
			outcomes = append(outcomes, Outcome{Path: c.Path(), Status: "unchanged"})
			result.Unchanged++
			continue
		}
		if _, ok := archiving[c.ItemID]; ok && c.Kind == plan.Delete {
			continue
		}
		key := c.ItemID
		if key == "" {
			key = "new\x00" + c.ItemTitle
		}
		b := byKey[key]
		if b == nil {
			b = &batch{itemID: c.ItemID, title: c.ItemTitle}
			byKey[key] = b
			batches = append(batches, b)
		}
		b.changes = append(b.changes, c)
		if c.Kind == plan.Delete {
			b.deletes = append(b.deletes, c.FieldID)
		} else {
			b.sets = append(b.sets, onepassword.FieldSet{ID: c.FieldID, Label: c.Label, Value: c.New, Concealed: c.Concealed})
		}
	}

	for _, b := range batches {
		var err error
		if b.itemID == "" {
			err = vault.CreateItem(ctx, b.title, b.sets)
		} else {
			err = vault.UpdateItem(ctx, b.itemID, b.sets, b.deletes)
		}
		for _, c := range b.changes {
			if err != nil {
				outcomes = append(outcomes, Outcome{Path: c.Path(), Status: "error", Err: err})
				result.Errors++
				continue
			}
			switch c.Kind {
			case plan.New:
				outcomes = append(outcomes, Outcome{Path: c.Path(), Status: "created"})
				result.Created++
			case plan.Changed:
				outcomes = append(outcomes, Outcome{Path: c.Path(), Status: "updated"})
				result.Updated++
			case plan.Delete:
				outcomes = append(outcomes, Outcome{Path: c.Path(), Status: "deleted"})
				result.Deleted++
			}
		}
	}

	for _, a := range p.Archives {
		if err := vault.ArchiveItem(ctx, a.ItemID); err != nil {
			outcomes = append(outcomes, Outcome{Path: a.Title, Status: "error", Err: err})
			result.Errors++
			continue
		}
		for _, c := range p.Changes {
			if c.Kind == plan.Delete && c.ItemID == a.ItemID {
				outcomes = append(outcomes, Outcome{Path: c.Path(), Status: "deleted"})
				result.Deleted++
			}
		}
		outcomes = append(outcomes, Outcome{Path: a.Title, Status: "archived"})
		result.Archived++
	}

	return outcomes, result
}
