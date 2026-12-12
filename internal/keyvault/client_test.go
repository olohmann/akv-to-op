package keyvault

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestFetchValues_KeepsOrderAndSkipsEmpty(t *testing.T) {
	values := map[string]string{"a": "1", "b": "", "c": "3", "d": "4"}
	secrets, skipped, err := fetchValues(context.Background(), []string{"a", "b", "c", "d"},
		func(_ context.Context, name string) (string, error) { return values[name], nil })
	if err != nil {
		t.Fatal(err)
	}
	want := []Secret{{"a", "1"}, {"c", "3"}, {"d", "4"}}
	if !slices.Equal(secrets, want) {
		t.Errorf("got %v, want %v", secrets, want)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], `"b"`) {
		t.Errorf("expected b to be skipped, got %v", skipped)
	}
}

func TestFetchValues_Error(t *testing.T) {
	_, _, err := fetchValues(context.Background(), []string{"a", "bad", "c"},
		func(_ context.Context, name string) (string, error) {
			if name == "bad" {
				return "", errors.New("forbidden")
			}
			return "v", nil
		})
	if err == nil || !strings.Contains(err.Error(), `"bad"`) {
		t.Errorf("expected error naming the secret, got %v", err)
	}
}
