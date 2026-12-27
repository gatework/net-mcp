// Command netdisco queries scoped observations directly or through a named MCP profile.
package main

import (
	"os"

	"github.com/gatework/net-mcp/internal/querycli"
)

func main() { os.Exit(querycli.Main("netdisco")) }
