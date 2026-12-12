package mapper

import (
	"regexp"
	"strings"
)

var invalidChars = regexp.MustCompile(`[^a-zA-Z0-9-]`)

// Sanitize lowercases s and replaces every character outside [a-z0-9-] with '-'.
func Sanitize(s string) string {
	return invalidChars.ReplaceAllString(strings.ToLower(s), "-")
}

// ToAKVName converts a 1Password item/section/field to the AKV secret name
// used by op-to-akv. It is the forward mapping that akv-to-op must stay
// compatible with.
// Input: "postgres", "AZURE", "storage-account" → "postgres-azure-storage-account"
func ToAKVName(itemName, sectionTitle, fieldLabel string) string {
	parts := []string{itemName}
	if sectionTitle != "" {
		parts = append(parts, sectionTitle)
	}
	parts = append(parts, fieldLabel)

	name := Sanitize(strings.Join(parts, "-"))
	if len(name) > 127 {
		name = name[:127]
	}
	return name
}

// ItemName returns the AKV-style prefix of a 1Password item title.
func ItemName(itemName string) string {
	return Sanitize(itemName)
}

// OPPath returns the human-readable 1Password path for display.
func OPPath(itemName, sectionTitle, fieldLabel string) string {
	if sectionTitle != "" {
		return itemName + "/" + sectionTitle + "/" + fieldLabel
	}
	return itemName + "/" + fieldLabel
}

// SplitName splits an AKV secret name on its first dash into a new item title
// and field label: "myapp-db-password" → "myapp", "db-password".
// A name without a usable dash has no field part and returns ok=false.
func SplitName(akvName string) (item, field string, ok bool) {
	i := strings.Index(akvName, "-")
	if i <= 0 || i == len(akvName)-1 {
		return "", "", false
	}
	return akvName[:i], akvName[i+1:], true
}

// plainSuffixes are trailing label tokens of fields that are not secret and
// are therefore stored as plain text rather than concealed.
var plainSuffixes = []string{"username", "user", "email", "host", "hostname", "url", "endpoint", "id"}

// IsConcealed reports whether a new field with this label should be stored
// as a concealed (masked) field. Everything is concealed unless it looks
// like a non-secret identifier.
func IsConcealed(label string) bool {
	l := strings.ToLower(label)
	for _, s := range plainSuffixes {
		if l == s || strings.HasSuffix(l, "-"+s) {
			return false
		}
	}
	return true
}
