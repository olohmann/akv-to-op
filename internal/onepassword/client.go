package onepassword

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/1password/onepassword-sdk-go"
)

// getAllBatchSize is the number of items fetched per Items().GetAll call.
const getAllBatchSize = 50

// Field is a syncable field of a 1Password item: it has a label and a value
// and is not a one-time password.
type Field struct {
	ID      string
	Label   string
	Section string
	Value   string
}

// Item is a 1Password item together with its syncable fields.
type Item struct {
	ID     string
	Title  string
	Fields []Field
}

// FieldSet creates or updates one field. An empty ID means "create".
type FieldSet struct {
	ID        string
	Label     string
	Value     string
	Concealed bool
}

// Vault is the set of operations used by the sync command on a single vault.
type Vault interface {
	ListItems(ctx context.Context) ([]Item, error)
	CreateItem(ctx context.Context, title string, fields []FieldSet) error
	UpdateItem(ctx context.Context, itemID string, set []FieldSet, deleteFieldIDs []string) error
	ArchiveItem(ctx context.Context, itemID string) error
}

// Client wraps the 1Password SDK client, bound to one vault after ResolveVault.
type Client struct {
	inner   *onepassword.Client
	vaultID string
}

var _ Vault = (*Client)(nil)

// NewClient creates a new 1Password client using the OP_SERVICE_ACCOUNT_TOKEN
// env var. version is reported to 1Password as the integration version.
func NewClient(ctx context.Context, version string) (*Client, error) {
	token := os.Getenv("OP_SERVICE_ACCOUNT_TOKEN")
	if token == "" {
		return nil, errors.New("OP_SERVICE_ACCOUNT_TOKEN environment variable is not set")
	}

	client, err := onepassword.NewClient(
		ctx,
		onepassword.WithServiceAccountToken(token),
		onepassword.WithIntegrationInfo("akv-to-op", version),
	)
	if err != nil {
		return nil, fmt.Errorf("creating 1Password client: %w", err)
	}

	return &Client{inner: client}, nil
}

// ResolveVault finds a vault by name and binds the client to it.
func (c *Client) ResolveVault(ctx context.Context, vaultName string) error {
	vaults, err := c.inner.Vaults().List(ctx)
	if err != nil {
		return fmt.Errorf("listing vaults: %w", err)
	}

	for _, v := range vaults {
		if v.Title == vaultName {
			c.vaultID = v.ID
			return nil
		}
	}
	return fmt.Errorf("vault %q not found", vaultName)
}

// ListItems returns all active items of the vault with their syncable fields.
// Items are fetched in batches to keep the number of API calls (and thus
// service account rate limit usage) low.
func (c *Client) ListItems(ctx context.Context) ([]Item, error) {
	activeOnly := onepassword.NewItemListFilterTypeVariantByState(&onepassword.ItemListFilterByStateInner{Active: true})
	overviews, err := c.inner.Items().List(ctx, c.vaultID, activeOnly)
	if err != nil {
		return nil, fmt.Errorf("listing items: %w", err)
	}

	titles := make(map[string]string, len(overviews))
	ids := make([]string, 0, len(overviews))
	for _, ov := range overviews {
		if ov.State == onepassword.ItemStateArchived {
			continue
		}
		titles[ov.ID] = ov.Title
		ids = append(ids, ov.ID)
	}

	items := make([]Item, 0, len(ids))
	for batch := range slices.Chunk(ids, getAllBatchSize) {
		resp, err := c.inner.Items().GetAll(ctx, c.vaultID, batch)
		if err != nil {
			return nil, fmt.Errorf("getting items: %w", err)
		}
		for i, r := range resp.IndividualResponses {
			if r.Error != nil {
				// Deleted between List and GetAll: nothing to sync.
				if r.Error.Type == onepassword.ItemsGetAllErrorTypeVariantItemNotFound {
					continue
				}
				title := ""
				if i < len(batch) {
					title = titles[batch[i]]
				}
				return nil, fmt.Errorf("getting item %q: %s", title, r.Error.Type)
			}
			if r.Content != nil {
				items = append(items, toItem(*r.Content))
			}
		}
	}
	return items, nil
}

// toItem extracts the syncable fields of a 1Password item.
func toItem(full onepassword.Item) Item {
	sectionTitles := make(map[string]string, len(full.Sections))
	for _, s := range full.Sections {
		sectionTitles[s.ID] = s.Title
	}

	item := Item{ID: full.ID, Title: full.Title}
	for _, f := range full.Fields {
		if f.Title == "" || f.Value == "" || f.FieldType == onepassword.ItemFieldTypeTOTP {
			continue
		}
		section := ""
		if f.SectionID != nil {
			section = sectionTitles[*f.SectionID]
		}
		item.Fields = append(item.Fields, Field{ID: f.ID, Label: f.Title, Section: section, Value: f.Value})
	}
	return item
}

// CreateItem creates a new Server item holding the given fields.
func (c *Client) CreateItem(ctx context.Context, title string, fields []FieldSet) error {
	params := onepassword.ItemCreateParams{
		Category: onepassword.ItemCategoryServer,
		VaultID:  c.vaultID,
		Title:    title,
	}
	for _, f := range fields {
		params.Fields = append(params.Fields, newField(f))
	}
	if _, err := c.inner.Items().Create(ctx, params); err != nil {
		return fmt.Errorf("creating item %q: %w", title, err)
	}
	return nil
}

// UpdateItem applies field changes to the current version of an item in one write.
func (c *Client) UpdateItem(ctx context.Context, itemID string, set []FieldSet, deleteFieldIDs []string) error {
	item, err := c.inner.Items().Get(ctx, c.vaultID, itemID)
	if err != nil {
		return fmt.Errorf("getting item %q: %w", itemID, err)
	}

	remove := make(map[string]struct{}, len(deleteFieldIDs))
	for _, id := range deleteFieldIDs {
		remove[id] = struct{}{}
	}
	kept := item.Fields[:0]
	for _, f := range item.Fields {
		if _, ok := remove[f.ID]; !ok {
			kept = append(kept, f)
		}
	}
	item.Fields = kept

	for _, s := range set {
		if s.ID == "" {
			item.Fields = append(item.Fields, newField(s))
			continue
		}
		found := false
		for i := range item.Fields {
			if item.Fields[i].ID == s.ID {
				item.Fields[i].Value = s.Value
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("item %q: field %q no longer exists", item.Title, s.Label)
		}
	}

	if _, err := c.inner.Items().Put(ctx, item); err != nil {
		return fmt.Errorf("updating item %q: %w", item.Title, err)
	}
	return nil
}

// ArchiveItem moves an item to the archive (recoverable).
func (c *Client) ArchiveItem(ctx context.Context, itemID string) error {
	if err := c.inner.Items().Archive(ctx, c.vaultID, itemID); err != nil {
		return fmt.Errorf("archiving item %q: %w", itemID, err)
	}
	return nil
}

func newField(s FieldSet) onepassword.ItemField {
	t := onepassword.ItemFieldTypeText
	if s.Concealed {
		t = onepassword.ItemFieldTypeConcealed
	}
	return onepassword.ItemField{ID: randomID(), Title: s.Label, Value: s.Value, FieldType: t}
}

func randomID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return hex.EncodeToString(b)
}
