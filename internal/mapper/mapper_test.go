package mapper

import (
	"strings"
	"testing"
)

func TestToAKVName(t *testing.T) {
	tests := []struct {
		item, section, label, want string
	}{
		{"myapp", "", "db-password", "myapp-db-password"},
		{"postgres", "AZURE", "storage-account", "postgres-azure-storage-account"},
		{"My Item", "", "API Key_v2", "my-item-api-key-v2"},
		{"Grüße", "", "pw", "gr--e-pw"},
		{strings.Repeat("a", 200), "", "x", strings.Repeat("a", 127)},
	}
	for _, tt := range tests {
		if got := ToAKVName(tt.item, tt.section, tt.label); got != tt.want {
			t.Errorf("ToAKVName(%q, %q, %q) = %q, want %q", tt.item, tt.section, tt.label, got, tt.want)
		}
	}
}

func TestSplitName(t *testing.T) {
	tests := []struct {
		in, item, field string
		ok              bool
	}{
		{"myapp-db-password", "myapp", "db-password", true},
		{"a-b", "a", "b", true},
		{"standalone", "", "", false},
		{"-leading", "", "", false},
		{"trailing-", "", "", false},
	}
	for _, tt := range tests {
		item, field, ok := SplitName(tt.in)
		if item != tt.item || field != tt.field || ok != tt.ok {
			t.Errorf("SplitName(%q) = %q, %q, %v", tt.in, item, field, ok)
		}
	}
}

func TestIsConcealed(t *testing.T) {
	tests := map[string]bool{
		"password":       true,
		"db-password":    true,
		"username":       false,
		"admin-USERNAME": false,
		"client-id":      false,
		"id":             false,
		"guid":           true, // suffix must be a whole token
		"api-url":        false,
		"userpass":       true,
	}
	for label, want := range tests {
		if got := IsConcealed(label); got != want {
			t.Errorf("IsConcealed(%q) = %v, want %v", label, got, want)
		}
	}
}
