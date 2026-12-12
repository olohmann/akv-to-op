package keyvault

import (
	"context"
	"fmt"
	"slices"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"golang.org/x/sync/errgroup"
)

// fetchConcurrency is the number of secret values read from Key Vault in parallel.
const fetchConcurrency = 8

// Secret is the latest value of an enabled secret.
type Secret struct {
	Name  string
	Value string
}

// SecretSource reads secrets from a Key Vault.
type SecretSource interface {
	// ListSecrets returns the syncable secrets sorted by name, plus a
	// human-readable warning for every secret that was skipped.
	ListSecrets(ctx context.Context) (secrets []Secret, skipped []string, err error)
}

// Client wraps the Azure Key Vault secrets client.
type Client struct {
	inner *azsecrets.Client
}

var _ SecretSource = (*Client)(nil)

// NewClient creates a new Azure Key Vault client using DefaultAzureCredential.
func NewClient(vaultName string) (*Client, error) {
	vaultURL := fmt.Sprintf("https://%s.vault.azure.net", vaultName)

	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("creating Azure credential: %w", err)
	}

	client, err := azsecrets.NewClient(vaultURL, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("creating Key Vault client: %w", err)
	}

	return &Client{inner: client}, nil
}

// ListSecrets returns the latest value of every enabled, non-managed secret,
// sorted by name. Disabled secrets and secrets without a value are skipped.
func (c *Client) ListSecrets(ctx context.Context) ([]Secret, []string, error) {
	var names, skipped []string
	pager := c.inner.NewListSecretPropertiesPager(nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("listing secrets: %w", err)
		}
		for _, props := range page.Value {
			if props.ID == nil {
				continue
			}
			// Skip managed secrets (e.g. certificate-backing secrets)
			if props.Managed != nil && *props.Managed {
				continue
			}
			if props.Attributes != nil && props.Attributes.Enabled != nil && !*props.Attributes.Enabled {
				skipped = append(skipped, fmt.Sprintf("skipping disabled secret %q", props.ID.Name()))
				continue
			}
			names = append(names, props.ID.Name())
		}
	}
	slices.Sort(names)

	secrets, empty, err := fetchValues(ctx, names, func(ctx context.Context, name string) (string, error) {
		resp, err := c.inner.GetSecret(ctx, name, "", nil)
		if err != nil {
			return "", err
		}
		if resp.Value == nil {
			return "", nil
		}
		return *resp.Value, nil
	})
	return secrets, append(skipped, empty...), err
}

// fetchValues reads the value of every named secret with bounded
// concurrency. The result keeps the order of names; secrets with an empty
// value are omitted and reported in skipped. The first error aborts the
// remaining reads.
func fetchValues(ctx context.Context, names []string, get func(ctx context.Context, name string) (string, error)) (secrets []Secret, skipped []string, err error) {
	values := make([]string, len(names))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(fetchConcurrency)
	for i, name := range names {
		g.Go(func() error {
			v, err := get(gctx, name)
			if err != nil {
				return fmt.Errorf("getting secret %q: %w", name, err)
			}
			values[i] = v
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, nil, err
	}

	secrets = make([]Secret, 0, len(names))
	for i, name := range names {
		if values[i] == "" {
			skipped = append(skipped, fmt.Sprintf("skipping secret %q with empty value", name))
			continue
		}
		secrets = append(secrets, Secret{Name: name, Value: values[i]})
	}
	return secrets, skipped, nil
}
