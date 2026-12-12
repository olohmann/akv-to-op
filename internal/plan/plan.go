// Package plan computes how a set of Azure Key Vault secrets maps onto a
// 1Password vault and which changes are required to make them match.
package plan

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/olohmann/akv-to-op/internal/keyvault"
	"github.com/olohmann/akv-to-op/internal/mapper"
	op "github.com/olohmann/akv-to-op/internal/onepassword"
)

// DefaultFieldLabel is the label of the field that holds the value of a
// secret that has no dash in its name (and thus no field part).
const DefaultFieldLabel = "password"

// bareLabels are the existing field labels that can hold the value of a
// secret whose name is exactly an item's name, in order of preference.
var bareLabels = []string{"credential", "password", "value"}

type Kind int

const (
	New Kind = iota
	Changed
	Unchanged
	Delete
)

func (k Kind) String() string {
	switch k {
	case New:
		return "new"
	case Changed:
		return "changed"
	case Unchanged:
		return "unchanged"
	case Delete:
		return "delete"
	}
	return "unknown"
}

// Change is the planned fate of one 1Password field.
type Change struct {
	Kind      Kind
	Secret    string // AKV secret name
	ItemID    string // empty if the item does not exist yet
	ItemTitle string
	Section   string
	Label     string
	FieldID   string // empty if the field does not exist yet
	Concealed bool   // type for new fields
	Old, New  string
}

// NewItem reports whether the change belongs to an item that must be created.
func (c Change) NewItem() bool { return c.ItemID == "" }

// NewField reports whether the change creates a field.
func (c Change) NewField() bool { return c.Kind == New }

// Path is the human-readable 1Password location of the field.
func (c Change) Path() string { return mapper.OPPath(c.ItemTitle, c.Section, c.Label) }

// Archive is an item that is left without synced fields in mirror mode.
type Archive struct {
	ItemID string
	Title  string
}

// Plan is the full set of changes for a sync run.
type Plan struct {
	Changes  []Change
	Archives []Archive
	Warnings []string
}

// Count returns the number of changes of the given kind.
func (p Plan) Count(k Kind) int {
	n := 0
	for _, c := range p.Changes {
		if c.Kind == k {
			n++
		}
	}
	return n
}

// HasChanges reports whether applying the plan would modify the vault.
func (p Plan) HasChanges() bool {
	return len(p.Archives) > 0 || p.Count(New) > 0 || p.Count(Changed) > 0 || p.Count(Delete) > 0
}

type fieldRef struct {
	item  *op.Item
	field *op.Field
}

// Build maps secrets onto the existing items and returns the plan.
//
// A secret name is resolved in this order:
//  1. it equals the AKV name op-to-akv would give an existing field
//     (item[-section]-label): that field is updated;
//  2. it equals an item name: the item's credential/password/value field is updated;
//  3. it starts with an existing item name followed by a dash: the rest
//     becomes a new field in the longest matching item;
//  4. otherwise a new item is created, split on the first dash
//     (item "myapp", field "db-password"), or field "password" if there is no dash.
//
// Matching is case-insensitive, like Key Vault secret names. New items and
// fields keep the casing of the secret name.
//
// With mirror, fields that no secret maps to are deleted, and items left
// without any synced field are archived.
func Build(secrets []keyvault.Secret, items []op.Item, mirror bool) Plan {
	var p Plan

	index := make(map[string]fieldRef)
	protected := make(map[string]struct{}) // field IDs never deleted by mirror
	for i := range items {
		it := &items[i]
		for j := range it.Fields {
			f := &it.Fields[j]
			name := mapper.ToAKVName(it.Title, f.Section, f.Label)
			if prev, ok := index[name]; ok {
				p.warnf("%q and %q both map to AKV name %q; the latter is ignored",
					mapper.OPPath(prev.item.Title, prev.field.Section, prev.field.Label),
					mapper.OPPath(it.Title, f.Section, f.Label), name)
				protected[f.ID] = struct{}{}
				continue
			}
			index[name] = fieldRef{it, f}
		}
	}

	// Longest item name first so that "billing-api" wins over "billing".
	byPrefix := make([]*op.Item, len(items))
	for i := range items {
		byPrefix[i] = &items[i]
	}
	slices.SortStableFunc(byPrefix, func(a, b *op.Item) int {
		return cmp.Compare(len(mapper.ItemName(b.Title)), len(mapper.ItemName(a.Title)))
	})

	claimed := make(map[string]string)     // existing field ID → secret
	newLabels := make(map[string]struct{}) // item key + label of planned new fields
	newItems := make(map[string]string)    // lowercased title → title of planned new items
	touched := make(map[string]struct{})   // existing item IDs that keep or gain fields

	for _, s := range secrets {
		c := resolve(s, index, byPrefix)
		if c.NewItem() {
			// "Webapp-a" and "webapp-b" go into the same new item.
			if title, ok := newItems[strings.ToLower(c.ItemTitle)]; ok {
				c.ItemTitle = title
			} else {
				newItems[strings.ToLower(c.ItemTitle)] = c.ItemTitle
			}
		}
		if c.NewField() {
			key := c.ItemID + "\x00" + strings.ToLower(c.ItemTitle+"\x00"+c.Label)
			if _, dup := newLabels[key]; dup {
				p.warnf("secret %q would duplicate field %q in item %q; ignored", s.Name, c.Label, c.ItemTitle)
				continue
			}
			newLabels[key] = struct{}{}
		}
		if c.FieldID != "" {
			if other, dup := claimed[c.FieldID]; dup {
				p.warnf("secrets %q and %q both map to %q; %q is ignored", other, s.Name, c.Path(), s.Name)
				continue
			}
			claimed[c.FieldID] = s.Name
		}
		if c.ItemID != "" {
			touched[c.ItemID] = struct{}{}
		}
		p.Changes = append(p.Changes, c)
	}

	if mirror {
		for i := range items {
			it := &items[i]
			var deleted int
			for _, f := range it.Fields {
				if _, ok := claimed[f.ID]; ok {
					continue
				}
				if _, ok := protected[f.ID]; ok {
					continue
				}
				deleted++
				p.Changes = append(p.Changes, Change{
					Kind: Delete, Secret: mapper.ToAKVName(it.Title, f.Section, f.Label),
					ItemID: it.ID, ItemTitle: it.Title, Section: f.Section, Label: f.Label,
					FieldID: f.ID, Old: f.Value,
				})
			}
			if _, keep := touched[it.ID]; deleted > 0 && deleted == len(it.Fields) && !keep {
				p.Archives = append(p.Archives, Archive{ItemID: it.ID, Title: it.Title})
			}
		}
	}

	return p
}

func (p *Plan) warnf(format string, args ...any) {
	p.Warnings = append(p.Warnings, fmt.Sprintf(format, args...))
}

func resolve(s keyvault.Secret, index map[string]fieldRef, byPrefix []*op.Item) Change {
	// Index keys and item prefixes are lowercase; AKV names are case-insensitive.
	name := strings.ToLower(s.Name)
	if ref, ok := index[name]; ok {
		return existing(s, ref.item, ref.field)
	}

	for _, it := range byPrefix {
		prefix := mapper.ItemName(it.Title)
		if name == prefix {
			for _, label := range bareLabels {
				for i := range it.Fields {
					if strings.EqualFold(it.Fields[i].Label, label) && it.Fields[i].Section == "" {
						return existing(s, it, &it.Fields[i])
					}
				}
			}
			return newField(s, it.ID, it.Title, DefaultFieldLabel)
		}
		// AKV names are ASCII, so name and s.Name have the same byte offsets.
		if strings.HasPrefix(name, prefix+"-") && len(s.Name) > len(prefix)+1 {
			return newField(s, it.ID, it.Title, s.Name[len(prefix)+1:])
		}
	}

	title, label, ok := mapper.SplitName(s.Name)
	if !ok {
		title, label = s.Name, DefaultFieldLabel
	}
	return newField(s, "", title, label)
}

func existing(s keyvault.Secret, it *op.Item, f *op.Field) Change {
	c := Change{
		Kind: Unchanged, Secret: s.Name, ItemID: it.ID, ItemTitle: it.Title,
		Section: f.Section, Label: f.Label, FieldID: f.ID, Old: f.Value, New: s.Value,
	}
	if f.Value != s.Value {
		c.Kind = Changed
	}
	return c
}

func newField(s keyvault.Secret, itemID, title, label string) Change {
	return Change{
		Kind: New, Secret: s.Name, ItemID: itemID, ItemTitle: title,
		Label: label, Concealed: mapper.IsConcealed(label), New: s.Value,
	}
}
