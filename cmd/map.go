package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var mapCmd = &cobra.Command{
	Use:   "map",
	Short: "Print where each AKV secret would be stored in 1Password",
	Long:  "Reads secrets from Azure Key Vault and the existing 1Password items and prints the resulting mapping (names only, no values). Nothing is written.",
	RunE:  runMap,
}

func init() {
	addTargetFlags(mapCmd)
}

func runMap(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()

	resolvedVault, resolvedAKV, err := resolveTargets()
	if err != nil {
		return err
	}

	fmt.Printf("Source: Azure Key Vault %q\n", resolvedAKV)
	fmt.Printf("Target: 1Password vault %q\n\n", resolvedVault)

	akvClient, opClient, err := connect(ctx, resolvedVault, resolvedAKV)
	if err != nil {
		return err
	}

	p, err := loadPlan(ctx, akvClient, opClient, false)
	if err != nil {
		return err
	}
	printWarnings(os.Stderr, p)

	fmt.Printf("  %-40s → %s\n", "AKV Secret Name", "1Password Path")
	fmt.Printf("  %-40s   %s\n", "----------------------------------------", "----------------------------------------")
	for _, c := range p.Changes {
		fmt.Printf("  %-40s → %s\n", c.Secret, c.Path())
	}
	return nil
}
