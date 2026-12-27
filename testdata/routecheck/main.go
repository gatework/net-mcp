// Command routecheck verifies captured MCP responses against the advertised
// public JSON Schemas. By default every advertised tool must have a business result.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

type entry struct {
	Tool     string             `json:"tool"`
	Schema   *jsonschema.Schema `json:"schema"`
	Document map[string]any     `json:"document"`
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: routecheck DOMAIN TRACE.jsonl [REQUIRED_TOOL ...]")
		os.Exit(2)
	}
	if err := check(os.Args[1], os.Args[2], os.Args[3:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func check(domain, path string, required []string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	schemas := map[string]*jsonschema.Resolved{}
	var responses []entry
	decoder := json.NewDecoder(file)
	for {
		var row entry
		if err := decoder.Decode(&row); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		if !strings.HasPrefix(row.Tool, domain+"_") {
			continue
		}
		if row.Schema == nil {
			responses = append(responses, row)
			continue
		}
		schema, err := row.Schema.Resolve(nil)
		if err != nil {
			return fmt.Errorf("%s output schema: %w", row.Tool, err)
		}
		schemas[row.Tool] = schema
	}
	if len(schemas) == 0 {
		return fmt.Errorf("%s: no tools/list found", domain)
	}
	success := map[string]bool{}
	for _, row := range responses {
		schema := schemas[row.Tool]
		if schema == nil {
			return fmt.Errorf("%s: no advertised schema", row.Tool)
		}
		if err := schema.Validate(row.Document); err != nil {
			return fmt.Errorf("%s output: %w", row.Tool, err)
		}
		issues, _ := row.Document["issues"].([]any)
		for _, item := range issues {
			issue, _ := item.(map[string]any)
			switch issue["code"] {
			case "invalid_result", "operation_failed":
				return fmt.Errorf("%s: %s", row.Tool, issue["code"])
			}
		}
		status, _ := row.Document["status"].(string)
		if slices.Contains([]string{"ok", "partial", "findings", "needs_review", "requires_operator"}, status) && row.Document["result"] != nil {
			success[row.Tool] = true
		}
	}
	var missing []string
	if len(required) == 0 {
		for name := range schemas {
			required = append(required, name)
		}
	}
	for _, name := range required {
		if !success[name] {
			missing = append(missing, name)
		}
	}
	slices.Sort(missing)
	if len(missing) > 0 {
		return fmt.Errorf("%s: %d/%d tools returned a business result, missing %s", domain, len(success), len(schemas), strings.Join(missing, ", "))
	}
	fmt.Printf("%s: %d/%d tools exercised, %d responses validated\n", domain, len(success), len(schemas), len(responses))
	return nil
}
