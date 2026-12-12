package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/olohmann/akv-to-op/internal/keyvault"
	op "github.com/olohmann/akv-to-op/internal/onepassword"
	"github.com/olohmann/akv-to-op/internal/plan"
)

type mockVault struct {
	items    []op.Item
	created  map[string][]op.FieldSet
	updated  map[string][]op.FieldSet
	deleted  map[string][]string
	archived []string
	failOn   string // item title or ID whose write fails
}

func newMockVault(items []op.Item) *mockVault {
	return &mockVault{items: items, created: map[string][]op.FieldSet{}, updated: map[string][]op.FieldSet{}, deleted: map[string][]string{}}
}

func (m *mockVault) ListItems(context.Context) ([]op.Item, error) { return m.items, nil }
func (m *mockVault) CreateItem(_ context.Context, title string, f []op.FieldSet) error {
	if title == m.failOn {
		return errors.New("boom")
	}
	m.created[title] = f
	return nil
}

func (m *mockVault) UpdateItem(_ context.Context, id string, set []op.FieldSet, del []string) error {
	if id == m.failOn {
		return errors.New("boom")
	}
	m.updated[id] = set
	m.deleted[id] = del
	return nil
}

func (m *mockVault) ArchiveItem(_ context.Context, id string) error {
	m.archived = append(m.archived, id)
	return nil
}

func fixture() ([]keyvault.Secret, []op.Item) {
	items := []op.Item{
		{ID: "i-myapp", Title: "myapp", Fields: []op.Field{
			{ID: "f1", Label: "db-password", Value: "old-secret"},
			{ID: "f2", Label: "db-username", Value: "myapp"},
		}},
		{ID: "i-old", Title: "old", Fields: []op.Field{{ID: "o1", Label: "a", Value: "x"}}},
	}
	secrets := []keyvault.Secret{
		{Name: "myapp-db-password", Value: "brand-new-secret"},
		{Name: "myapp-db-username", Value: "myapp"},
		{Name: "myapp-jwt-secret", Value: "s3cr3t-jwt-value"},
		{Name: "webapp-admin-password", Value: "p"},
		{Name: "webapp-admin-username", Value: "admin"},
	}
	return secrets, items
}

func TestApply_BatchesPerItem(t *testing.T) {
	secrets, items := fixture()
	v := newMockVault(items)
	p := plan.Build(secrets, items, true)

	outcomes, r := Apply(context.Background(), v, p)

	if len(v.created["webapp"]) != 2 {
		t.Errorf("new item webapp must be created once with 2 fields, got %+v", v.created)
	}
	if got := v.updated["i-myapp"]; len(got) != 2 { // changed password + new jwt-secret
		t.Errorf("myapp must be updated in one write with 2 sets, got %+v", got)
	}
	if len(v.archived) != 1 || v.archived[0] != "i-old" {
		t.Errorf("expected i-old archived, got %v", v.archived)
	}
	if _, ok := v.updated["i-old"]; ok {
		t.Error("archived item must not also be updated")
	}
	want := Result{Created: 2 + 1, Updated: 1, Unchanged: 1, Deleted: 1, Archived: 1}
	if r != want {
		t.Errorf("got %+v, want %+v", r, want)
	}
	if len(outcomes) == 0 {
		t.Error("no outcomes")
	}
}

func TestApply_ErrorsCountPerChange(t *testing.T) {
	secrets, items := fixture()
	v := newMockVault(items)
	v.failOn = "webapp"
	_, r := Apply(context.Background(), v, plan.Build(secrets, items, false))
	if r.Errors != 2 {
		t.Errorf("expected 2 errors, got %d", r.Errors)
	}
	if r.Updated != 1 || r.Created != 1 {
		t.Errorf("other items must still be applied: %+v", r)
	}
}

func TestPrintDiff_MasksValuesByDefault(t *testing.T) {
	secrets, items := fixture()
	p := plan.Build(secrets, items, true)

	var masked bytes.Buffer
	printDiff(&masked, p, false)
	out := masked.String()
	for _, secret := range []string{"old-secret", "brand-new-secret", "s3cr3t-jwt-value"} {
		if strings.Contains(out, secret) {
			t.Errorf("masked diff leaks %q:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "~ myapp/db-password") || !strings.Contains(out, "+ webapp/admin-password") || !strings.Contains(out, "- old/a") {
		t.Errorf("diff missing expected entries:\n%s", out)
	}
	if strings.Contains(out, "db-username") {
		t.Errorf("unchanged fields must not be shown:\n%s", out)
	}

	var clear bytes.Buffer
	printDiff(&clear, p, true)
	if !strings.Contains(clear.String(), "- old-secret") || !strings.Contains(clear.String(), "+ brand-new-secret") {
		t.Errorf("--show-values must print values:\n%s", clear.String())
	}
}

func TestPrintDiff_NoDifferences(t *testing.T) {
	var b bytes.Buffer
	printDiff(&b, plan.Plan{}, false)
	if !strings.Contains(b.String(), "No differences") {
		t.Error(b.String())
	}
}

func TestConfirmPrompt(t *testing.T) {
	for in, want := range map[string]bool{"y\n": true, "YES\n": true, "n\n": false, "\n": false, "": false} {
		if got := confirmPrompt(strings.NewReader(in)); got != want {
			t.Errorf("%q: got %v", in, got)
		}
	}
}
