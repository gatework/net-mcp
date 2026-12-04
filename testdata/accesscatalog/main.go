// Command accesscatalog exports the current suite's managed access declarations.
// A development suite can change its wire schemas before publication. Review
// candidate changes against the go.mod versions before updating the published
// fallback manifest; TestPublishedAccessBindings checks those exact bindings.
package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	bam "github.com/gatework/bam-cli/operator"
	baseline "github.com/gatework/baseline/operator"
	fabric "github.com/gatework/fabric/operator"
	firemon "github.com/gatework/firemon/operator"
	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/operator"
	swtele "github.com/gatework/swtele/operator"
	wireless "github.com/gatework/wireless/operator"
)

func main() {
	out := map[string][]string{}
	for _, catalog := range []func(string, string) []operator.Operation{bam.OperationsForEnvironment, baseline.OperationsForEnvironment, fabric.OperationsForEnvironment, firemon.OperationsForEnvironment, suite.ForEnvironment, swtele.OperationsForEnvironment, wireless.OperationsForEnvironment} {
		for _, op := range catalog("managed", "artifacts") {
			permission, scope := op.ManagedAccess()
			if permission == "" || scope == "" {
				continue
			}
			out[op.ID] = []string{server.AccessFingerprint(op), permission, scope}
		}
	}
	lines := make([]string, 0, len(out))
	for _, id := range slices.Sorted(maps.Keys(out)) {
		values, err := json.Marshal(out[id])
		if err != nil {
			panic(err)
		}
		lines = append(lines, fmt.Sprintf("  %q: %s", id, values))
	}
	if _, err := fmt.Fprintf(os.Stdout, "{\n%s\n}\n", strings.Join(lines, ",\n")); err != nil {
		panic(err)
	}
}
