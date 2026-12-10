package olm

import (
	"reflect"
	"testing"
)

func TestCancelChains(t *testing.T) {
	tests := []struct {
		name     string
		chainIds []string
		sites    int
		want     []string
	}{
		{"one per site", []string{"a", "b", "c"}, 3, []string{"a", "b", "c"}},
		{"older server, no chainIds", nil, 3, []string{""}},
		{"single reply without chainId", []string{""}, 1, []string{""}},
		{"fewer chainIds than sites", []string{"a"}, 3, []string{"a", ""}},
	}
	for _, tt := range tests {
		var got []string
		cancelChains(tt.chainIds, tt.sites, func(id string) { got = append(got, id) })
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: cancelled %q, want %q", tt.name, got, tt.want)
		}
	}
}
