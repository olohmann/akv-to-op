package plan

import (
	"testing"

	"github.com/olohmann/akv-to-op/internal/keyvault"
	op "github.com/olohmann/akv-to-op/internal/onepassword"
)

func sec(name, value string) keyvault.Secret { return keyvault.Secret{Name: name, Value: value} }

func byName(p Plan) map[string]Change {
	m := map[string]Change{}
	for _, c := range p.Changes {
		m[c.Secret] = c
	}
	return m
}

func testItems() []op.Item {
	return []op.Item{
		{ID: "i-myapp", Title: "myapp", Fields: []op.Field{
			{ID: "f1", Label: "db-password", Value: "old"},
			{ID: "f2", Label: "db-username", Value: "myapp"},
		}},
		{ID: "i-bak", Title: "backup-encryption-key", Fields: []op.Field{
			{ID: "f3", Label: "credential", Value: "k1"},
		}},
		{ID: "i-pg", Title: "postgres", Fields: []op.Field{
			{ID: "f4", Label: "storage-account", Section: "AZURE", Value: "sa"},
		}},
	}
}

func TestBuild_Resolution(t *testing.T) {
	p := Build([]keyvault.Secret{
		sec("myapp-db-password", "new"),             // existing field, changed
		sec("myapp-db-username", "myapp"),           // existing field, unchanged
		sec("myapp-jwt-secret", "j"),                // new field in existing item
		sec("backup-encryption-key", "k2"),          // bare name → credential field
		sec("postgres-azure-storage-account", "sa"), // sectioned field, unchanged
		sec("webapp-admin-password", "p"),           // new item, split on first dash
		sec("webapp-admin-username", "admin"),       // joins the same new item
		sec("standalone", "s"),                      // no dash → item/password
	}, testItems(), false)

	m := byName(p)
	check := func(name string, kind Kind, itemID, item, label string) {
		t.Helper()
		c, ok := m[name]
		if !ok {
			t.Fatalf("%s: missing", name)
		}
		if c.Kind != kind || c.ItemID != itemID || c.ItemTitle != item || c.Label != label {
			t.Errorf("%s: got kind=%v itemID=%q item=%q label=%q", name, c.Kind, c.ItemID, c.ItemTitle, c.Label)
		}
	}
	check("myapp-db-password", Changed, "i-myapp", "myapp", "db-password")
	check("myapp-db-username", Unchanged, "i-myapp", "myapp", "db-username")
	check("myapp-jwt-secret", New, "i-myapp", "myapp", "jwt-secret")
	check("backup-encryption-key", Changed, "i-bak", "backup-encryption-key", "credential")
	check("postgres-azure-storage-account", Unchanged, "i-pg", "postgres", "storage-account")
	check("webapp-admin-password", New, "", "webapp", "admin-password")
	check("webapp-admin-username", New, "", "webapp", "admin-username")
	check("standalone", New, "", "standalone", "password")

	if !m["webapp-admin-password"].Concealed || m["webapp-admin-username"].Concealed {
		t.Error("password must be concealed, username must not")
	}
	if p.HasChanges() == false || len(p.Archives) != 0 {
		t.Error("unexpected HasChanges/Archives")
	}
}

func TestBuild_LongestItemPrefixWins(t *testing.T) {
	items := []op.Item{
		{ID: "a", Title: "billing", Fields: []op.Field{{ID: "x", Label: "other", Value: "1"}}},
		{ID: "b", Title: "billing-api", Fields: []op.Field{{ID: "y", Label: "other", Value: "1"}}},
	}
	p := Build([]keyvault.Secret{sec("billing-api-token", "t")}, items, false)
	if c := p.Changes[0]; c.ItemID != "b" || c.Label != "token" {
		t.Errorf("got item %q label %q", c.ItemID, c.Label)
	}
}

func TestBuild_Idempotent(t *testing.T) {
	// After applying a plan, the resulting items must produce no further changes.
	secrets := []keyvault.Secret{sec("webapp-admin-password", "p"), sec("standalone", "s")}
	items := []op.Item{
		{ID: "1", Title: "webapp", Fields: []op.Field{{ID: "a", Label: "admin-password", Value: "p"}}},
		{ID: "2", Title: "standalone", Fields: []op.Field{{ID: "b", Label: "password", Value: "s"}}},
	}
	p := Build(secrets, items, true)
	if p.HasChanges() {
		t.Errorf("expected no changes, got %+v", p.Changes)
	}
}

func TestBuild_Mirror(t *testing.T) {
	items := append(testItems(), op.Item{ID: "i-old", Title: "old", Fields: []op.Field{
		{ID: "o1", Label: "a", Value: "1"}, {ID: "o2", Label: "b", Value: "2"},
	}})
	p := Build([]keyvault.Secret{sec("myapp-db-password", "old")}, items, true)

	deleted := map[string]bool{}
	for _, c := range p.Changes {
		if c.Kind == Delete {
			deleted[c.Secret] = true
		}
	}
	for _, want := range []string{"myapp-db-username", "backup-encryption-key-credential", "postgres-azure-storage-account", "old-a", "old-b"} {
		if !deleted[want] {
			t.Errorf("expected delete of %s", want)
		}
	}
	if deleted["myapp-db-password"] {
		t.Error("myapp-db-password is in AKV and must not be deleted")
	}

	archived := map[string]bool{}
	for _, a := range p.Archives {
		archived[a.ItemID] = true
	}
	if archived["i-myapp"] {
		t.Error("myapp still has a synced field; must not be archived")
	}
	if !archived["i-old"] || !archived["i-bak"] || !archived["i-pg"] {
		t.Errorf("emptied items must be archived, got %v", archived)
	}
}

func TestBuild_MirrorKeepsItemThatGainsField(t *testing.T) {
	items := []op.Item{{ID: "k", Title: "myapp", Fields: []op.Field{{ID: "f", Label: "old", Value: "1"}}}}
	p := Build([]keyvault.Secret{sec("myapp-new", "2")}, items, true)
	if len(p.Archives) != 0 {
		t.Error("item gaining a field must not be archived")
	}
}

func TestBuild_Collisions(t *testing.T) {
	items := []op.Item{{ID: "k", Title: "myapp", Fields: []op.Field{
		{ID: "f1", Label: "db-password", Value: "1"},
		{ID: "f2", Label: "DB Password", Value: "2"}, // same AKV name
	}}}
	p := Build([]keyvault.Secret{sec("myapp-db-password", "1")}, items, true)
	if len(p.Warnings) == 0 {
		t.Error("expected collision warning")
	}
	for _, c := range p.Changes {
		if c.Kind == Delete {
			t.Errorf("colliding field must be protected from mirror delete: %+v", c)
		}
	}
}

func TestBuild_DuplicateNewFieldIgnored(t *testing.T) {
	// "x" → x/password and "x-password" → x/password would collide.
	p := Build([]keyvault.Secret{sec("x", "1"), sec("x-password", "2")}, nil, false)
	if len(p.Changes) != 1 || len(p.Warnings) != 1 {
		t.Errorf("got %d changes, %d warnings", len(p.Changes), len(p.Warnings))
	}
}

func TestBuild_CaseInsensitive(t *testing.T) {
	secrets := []keyvault.Secret{
		sec("Myapp-DB-Password", "new"),    // existing field
		sec("MYAPP-Jwt-Secret", "j"),       // new field in existing item
		sec("Backup-Encryption-Key", "k2"), // bare item name
		sec("Webapp-Admin", "a"),           // new item ...
		sec("webapp-user", "u"),            // ... shared regardless of case
	}
	m := byName(Build(secrets, testItems(), false))

	if c := m["Myapp-DB-Password"]; c.Kind != Changed || c.FieldID != "f1" {
		t.Errorf("Myapp-DB-Password: got %+v", c)
	}
	if c := m["MYAPP-Jwt-Secret"]; c.Kind != New || c.ItemID != "i-myapp" || c.Label != "Jwt-Secret" {
		t.Errorf("MYAPP-Jwt-Secret: got %+v", c)
	}
	if c := m["Backup-Encryption-Key"]; c.Kind != Changed || c.FieldID != "f3" {
		t.Errorf("Backup-Encryption-Key: got %+v", c)
	}
	if a, u := m["Webapp-Admin"], m["webapp-user"]; a.ItemTitle != "Webapp" || u.ItemTitle != "Webapp" {
		t.Errorf("new item titles: %q, %q", a.ItemTitle, u.ItemTitle)
	}

	// Once created with the secret's casing, the next run is a no-op.
	items := []op.Item{{ID: "1", Title: "Webapp", Fields: []op.Field{
		{ID: "a", Label: "Admin", Value: "a"}, {ID: "b", Label: "user", Value: "u"},
	}}}
	if p := Build(secrets[3:], items, true); p.HasChanges() {
		t.Errorf("expected no changes, got %+v", p.Changes)
	}
}
