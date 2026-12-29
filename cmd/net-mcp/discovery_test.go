package main

import (
	"strings"
	"testing"
)

func TestDiscoveryParserIsolation(t *testing.T) {
	t.Parallel()
	tree := discoveryTree()
	for _, tc := range []struct{ path, allowed, forbidden string }{
		{"", "catalog allow config", "profile format json socket"},
		{"serve", "socket policy config", "profile format json"},
		{"token issue", "socket actor permission out json format", "profile config allow"},
		{"change approve", "id socket json", "config profile policy"},
		{"audit list", "limit actor socket", "config profile policy"},
		{"suite status", "json format", "config profile socket"},
		{"query zabbix host get", "host-id config profile json", "allow catalog socket"},
	} {
		cmd, rest, err := tree.Find(strings.Fields(tc.path))
		if err != nil || len(rest) > 0 {
			t.Fatalf("unknown command %s", tc.path)
		}
		for name := range strings.FieldsSeq(tc.allowed) {
			if cmd.Flag(name) == nil {
				t.Errorf("%s: missing --%s", tc.path, name)
			}
		}
		for name := range strings.FieldsSeq(tc.forbidden) {
			if cmd.Flag(name) != nil {
				t.Errorf("%s: foreign flag --%s", tc.path, name)
			}
		}
	}
}
