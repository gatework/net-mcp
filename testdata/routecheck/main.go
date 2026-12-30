// Command routecheck verifies captured MCP responses against the advertised
// public JSON Schemas. Every advertised tool needs a result or a verified human handoff by default.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

type scope struct {
	Session   string `json:"session"`
	Transport string `json:"transport"`
	Profile   string `json:"profile"`
	Tool      string `json:"tool"`
}
type contract struct {
	raw           entry
	input, output *jsonschema.Resolved
}
type entry struct {
	scope
	Input     *jsonschema.Schema `json:"input_schema"`
	Arguments map[string]any     `json:"arguments"`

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
	schemas := map[scope]contract{}
	names := map[string]bool{}
	success := map[string]bool{}
	responses := 0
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
		if row.Session == "" || row.Profile == "" || (row.Transport != "stdio" && row.Transport != "http") {
			return fmt.Errorf("%s: missing contract scope", row.Tool)
		}
		c, found := schemas[row.scope]
		if row.Schema != nil {
			if row.Input == nil || row.Document != nil {
				return fmt.Errorf("%s: missing input contract or ambiguous row", row.Tool)
			}
			if found {
				if !reflect.DeepEqual(row.Input, c.raw.Input) || !reflect.DeepEqual(row.Schema, c.raw.Schema) {
					return fmt.Errorf("%s: contract changed in session", row.Tool)
				}
				continue
			}
			in, err := row.Input.Resolve(nil)
			if err != nil {
				return fmt.Errorf("%s input schema: %w", row.Tool, err)
			}
			out, err := row.Schema.Resolve(nil)
			if err != nil {
				return fmt.Errorf("%s output schema: %w", row.Tool, err)
			}
			schemas[row.scope] = contract{row, in, out}
			names[row.Tool] = true
			continue
		}
		if !found || row.Arguments == nil || row.Document == nil {
			return fmt.Errorf("%s: missing session contract or payload", row.Tool)
		}
		responses++
		status, _ := row.Document["status"].(string)
		if err := c.input.Validate(row.Arguments); err != nil && status != "invalid" && status != "denied" {
			return fmt.Errorf("%s: accepted input outside schema (%s)", row.Tool, status)
		}
		if err := c.output.Validate(row.Document); err != nil {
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
		if needsConfirmation(row.Tool) && (status == "requires_operator" || row.Document["result"] != nil) {
			// Neither of the two route clients supports an interactive form.
			// A write here would be a regression, even after a valid handoff.
			if !confirmationHandoff(row, issues) {
				return fmt.Errorf("%s: expected a confirmation handoff without side effects", row.Tool)
			}
			success[row.Tool] = true
		} else if slices.Contains([]string{"ok", "partial", "findings", "needs_review", "requires_operator"}, status) && row.Document["result"] != nil {
			success[row.Tool] = true
		}
	}
	if len(names) == 0 {
		return fmt.Errorf("%s: no tools/list found", domain)
	}
	var missing []string
	if len(required) == 0 {
		for name := range names {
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
		return fmt.Errorf("%s: %d/%d tools returned a business result or verified handoff, missing %s", domain, len(success), len(names), strings.Join(missing, ", "))
	}
	fmt.Printf("%s: %d/%d tools exercised, %d responses validated\n", domain, len(success), len(names), responses)
	return nil
}

func needsConfirmation(tool string) bool {
	switch tool {
	case "baseline_standard_save", "baseline_survey_draft", "baseline_change_plan":
		return true
	}
	return false
}

func confirmationHandoff(row entry, issues []any) bool {
	doc := row.Document
	result, found := doc["result"]
	if !found || result != nil || doc["status"] != "requires_operator" || len(issues) != 1 {
		return false
	}
	op, _ := doc["operation"].(string)
	if strings.ReplaceAll(op, ".", "_") != row.Tool {
		return false
	}
	for _, key := range []string{"artifacts", "next_actions"} {
		if doc[key] != nil {
			if list, ok := doc[key].([]any); !ok || len(list) != 0 {
				return false
			}
		}
	}
	issue, _ := issues[0].(map[string]any)
	for _, key := range []string{"message", "instructions", "cli_template"} {
		text, _ := issue[key].(string)
		if strings.TrimSpace(text) == "" {
			return false
		}
	}
	return issue["code"] == "confirmation_required"
}
