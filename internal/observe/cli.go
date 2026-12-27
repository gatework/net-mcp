package observe

import (
	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/netops/v2/operator"
)

// QueryCatalog describes the public query syntax before credentials are loaded.
// It never returns executable handlers or the management catalog.
func QueryCatalog(module string) []operator.Operation {
	var ops []operator.Operation
	switch module {
	case "netdisco":
		ops = netdisco.QueryCatalog()
	case "zabbix", "assurance":
	default:
		return nil
	}
	for _, r := range routes(module) {
		ops = append(ops, operator.Operation{
			ID: module + "." + r.name, Description: r.description,
			InputSchema: r.input(), OutputSchema: r.schema,
		})
	}
	return ops
}
