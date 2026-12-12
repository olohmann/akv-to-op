package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/olohmann/akv-to-op/internal/keyvault"
	"github.com/olohmann/akv-to-op/internal/onepassword"
)

var (
	cfgFile string
	opVault string
	akvName string
)

var rootCmd = &cobra.Command{
	Use:           "akv-to-op",
	Short:         "Sync secrets from Azure Key Vault to 1Password",
	Long:          "CLI tool that reads all secrets from an Azure Key Vault and writes each one as a field of an item in a 1Password vault.",
	Version:       Version(),
	SilenceErrors: true, // main prints the error once
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Flags parsed fine; later errors are runtime errors, not usage errors.
		cmd.SilenceUsage = true
		return loadConfig()
	},
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default ~/.config/akv-to-op/config.yaml)")
	rootCmd.AddCommand(syncCmd)
	rootCmd.AddCommand(mapCmd)
}

// Execute runs the root command; ctx is cancelled on SIGINT/SIGTERM.
func Execute(ctx context.Context) error {
	return rootCmd.ExecuteContext(ctx)
}

// addTargetFlags registers the --op-vault and --akv-name flags on cmd.
func addTargetFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&opVault, "op-vault", "", "1Password vault name")
	cmd.Flags().StringVar(&akvName, "akv-name", "", "Azure Key Vault name")
}

// configEnvMapping maps Viper config keys to environment variable names.
var configEnvMapping = map[string]string{ //nolint:gosec // G101: env var names, not credentials
	"op-service-account-token": "OP_SERVICE_ACCOUNT_TOKEN",
	"azure-client-id":          "AZURE_CLIENT_ID",
	"azure-client-secret":      "AZURE_CLIENT_SECRET",
	"azure-tenant-id":          "AZURE_TENANT_ID",
}

func loadConfig() error {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("finding home directory: %w", err)
		}
		viper.AddConfigPath(filepath.Join(home, ".config", "akv-to-op"))
		viper.SetConfigName("config")
		viper.SetConfigType("yaml")
	}

	if err := viper.ReadInConfig(); err != nil {
		if errors.As(err, new(viper.ConfigFileNotFoundError)) {
			return nil // no config file is fine
		}
		return fmt.Errorf("reading config file: %w", err)
	}

	if msg := configPermWarning(viper.ConfigFileUsed()); msg != "" {
		fmt.Fprintf(os.Stderr, "  WARNING: %s\n\n", msg)
	}

	// Set env vars from config, but don't override existing env vars.
	for key, envVar := range configEnvMapping {
		if val := viper.GetString(key); val != "" && os.Getenv(envVar) == "" {
			if err := os.Setenv(envVar, val); err != nil {
				return fmt.Errorf("setting %s from config: %w", envVar, err)
			}
		}
	}

	return nil
}

// configPermWarning returns a warning if the config file at path, which may
// hold credentials, is accessible by users other than its owner.
func configPermWarning(path string) string {
	if runtime.GOOS == "windows" {
		return ""
	}
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Sprintf("config file %s is accessible by other users (mode %04o); restrict it with: chmod 600 %s",
			path, perm, path)
	}
	return ""
}

// resolveFlag returns the flag value if non-empty, otherwise falls back to the config key.
func resolveFlag(flagValue, configKey string) string {
	if flagValue != "" {
		return flagValue
	}
	return viper.GetString(configKey)
}

// resolveTargets returns the 1Password vault and Key Vault names from flags or config.
func resolveTargets() (vault, akv string, err error) {
	vault = resolveFlag(opVault, "op-vault")
	akv = resolveFlag(akvName, "akv-name")
	if vault == "" {
		return "", "", errors.New(`required flag "op-vault" not set (provide via flag or config file)`)
	}
	if akv == "" {
		return "", "", errors.New(`required flag "akv-name" not set (provide via flag or config file)`)
	}
	return vault, akv, nil
}

// connect creates both clients and binds the 1Password client to the vault.
func connect(ctx context.Context, vault, akv string) (*keyvault.Client, *onepassword.Client, error) {
	akvClient, err := keyvault.NewClient(akv)
	if err != nil {
		return nil, nil, err
	}
	opClient, err := onepassword.NewClient(ctx, Version())
	if err != nil {
		return nil, nil, err
	}
	if err := opClient.ResolveVault(ctx, vault); err != nil {
		return nil, nil, err
	}
	return akvClient, opClient, nil
}
