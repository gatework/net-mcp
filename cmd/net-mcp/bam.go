package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"

	bam "github.com/gatework/bam-cli/operator"
	"github.com/gatework/netops/bootstrap"
	op "github.com/gatework/netops/operator"
)

// bamOperations exposes BAM tasks against the server's selected evidence
// database. BAM server settings are resolved by the CLI. No task accepts an artifact.
func bamOperations(environment, _ string) []op.Operation {
	environment = cmp.Or(environment, "default")
	items := bam.Operations()
	for i := range items {
		items[i] = bindEnvironment(items[i], environment)
	}
	return items
}

// bindStdioBAMRefreshes restores missing filters on older BAM cache-miss
// suggestions. Only a matching read/collect pair with identical inputs can
// replay the request. Newer BAM versions provide their own complete action.
func bindStdioBAMRefreshes(items []op.Operation) {
	refreshes := make(map[string]op.Operation)
	for _, item := range items {
		if strings.HasPrefix(item.ID, "bam.") && strings.HasSuffix(item.ID, ".refresh") && item.Effect == "collect" {
			refreshes[item.ID] = item
		}
	}
	for i, item := range items {
		refresh, ok := refreshes[item.ID+".refresh"]
		props, _ := item.InputSchema["properties"].(map[string]any)
		if ok && item.Effect == "read" && props["environment"] != nil && reflect.DeepEqual(item.InputSchema, refresh.InputSchema) {
			items[i].Invoke = stdioBAMRead(item, refresh.ID)
		}
	}
}

func stdioBAMRead(item op.Operation, refresh string) func(context.Context, map[string]any) (map[string]any, error) {
	return func(ctx context.Context, input map[string]any) (map[string]any, error) {
		if _, explicit := input["environment"]; !explicit {
			home, _ := os.UserHomeDir()
			layout := bootstrap.Env{App: "bam", Home: home, Environ: bootstrap.Environ(os.Environ())}
			name, _, _, err := layout.SuiteProfile(ctx, "", "")
			if err != nil {
				return nil, err
			}
			args := map[string]any{"environment": name}
			maps.Copy(args, input)
			input = args
		}
		doc, err := item.Invoke(ctx, input)
		if err != nil {
			return nil, err
		}
		actions, _ := doc["next_actions"].([]any)
		for _, row := range actions {
			action, _ := row.(map[string]any)
			if action["operation"] == refresh && len(action) == 1 {
				return doc, bindRefreshArgs(doc, action, input)
			}
		}
		return doc, nil
	}
}

func bindEnvironment(item op.Operation, environment string) op.Operation {
	// The original binding retains its full schema to validate the injected flag.
	properties, _ := item.InputSchema["properties"].(map[string]any)
	properties = maps.Clone(properties)
	delete(properties, "environment")
	item.InputSchema["properties"] = properties

	if item.Effect == "operator_cli" {
		// Keep the native usage, including required operands that the operator supplies.
		item.Route = slices.Insert(item.Route, 1, "--environment", environment)
		item.Usage = strings.Replace(item.Usage, "bam ", "bam --environment "+environment+" ", 1)
	}

	invoke := item.Invoke
	item.Invoke = func(ctx context.Context, input map[string]any) (map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, supplied := input["environment"]; supplied {
			return nil, errors.New("bam: the endpoint selects the environment")
		}
		if item.Effect == "operator_cli" {
			return op.Handoff(item), nil
		}
		args := map[string]any{"environment": environment}
		maps.Copy(args, input)
		doc, err := invoke(ctx, args)
		if err != nil {
			return nil, err
		}
		return doc, bindRefresh(doc, input)
	}
	return item
}

// A cache miss points to the same query with collect permission. Supply all of
// its original filters so clients can replay it directly at this endpoint.
func bindRefresh(doc, input map[string]any) error {
	actions, _ := doc["next_actions"].([]any)
	for _, value := range actions {
		action, _ := value.(map[string]any)
		id, _ := action["operation"].(string)
		if !strings.HasSuffix(id, ".refresh") {
			continue
		}
		if err := bindRefreshArgs(doc, action, input); err != nil {
			return err
		}
	}
	return nil
}

func bindRefreshArgs(doc, action, input map[string]any) error {
	// The CLI places the same suggestion inside the evidence describing the miss.
	var evidence map[string]any
	raw, _ := doc["evidence"].(json.RawMessage)
	if err := json.Unmarshal(raw, &evidence); err != nil {
		return err
	}
	args := map[string]any{}
	maps.Copy(args, input)
	action["arguments"] = args
	if nested, ok := evidence["next_action"].(map[string]any); ok && nested["operation"] == action["operation"] {
		nested["arguments"] = args
		doc["evidence"] = evidence
	}
	return nil
}
