package server

import (
	"context"
	"errors"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type workflowPrompt struct {
	name, title, argument, description, workflow string
}

var guides = []struct {
	anchor, routing string
	workflows       []workflowPrompt
}{
	{"firemon.search.plan", firemonRouting, firemonWorkflows},
	{"fabric.status", fabricRouting, fabricWorkflows},
	{"wireless.status", wirelessRouting, wirelessWorkflows},
	{"swtele.ledger.list", swteleRouting, swteleWorkflows},
	{"baseline.check", baselineRouting, baselineWorkflows},
	{"bam.ip", bamRouting, bamWorkflows},
	{"netops.locate", netopsRouting, netopsWorkflows},
}

func (p workflowPrompt) register(server *mcp.Server) {
	server.AddPrompt(&mcp.Prompt{
		Name: p.name, Title: p.title, Description: p.description,
		Arguments: []*mcp.PromptArgument{{Name: p.argument, Description: p.description}},
	}, p.get)
}

func (p workflowPrompt) get(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
	messages := []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: p.workflow}}}
	for name, value := range req.Params.Arguments {
		if name != p.argument || len(value) > 4096 {
			return nil, errors.New("提示词参数无效")
		}
		if strings.TrimSpace(value) != "" {
			messages = append(messages, &mcp.PromptMessage{Role: "user", Content: &mcp.TextContent{Text: p.description + "\n" + value}})
		}
	}
	return &mcp.GetPromptResult{Description: p.title, Messages: messages}, nil
}
