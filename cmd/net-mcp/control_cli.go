package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/net-mcp/internal/querycli"
	"github.com/gatework/net-mcp/internal/security"
)

const controlUsage = `net-mcp token issue --actor USER [--module MODULE] [--permission PERMISSION] [--field FIELD] [--scope SELECTOR] [--ttl 720h]
net-mcp token list
net-mcp token rotate --id TOKEN_ID [--ttl 720h]
net-mcp token revoke --id TOKEN_ID
net-mcp audit list|export [--actor USER] [--device DEVICE] [--change CHANGE_ID] [--since RFC3339] [--until RFC3339] [--after EVENT_ID]
net-mcp audit show --id EVENT_ID
net-mcp change approve --id CHANGE_ID
net-mcp change issue-token --id CHANGE_ID --out ABSOLUTE_FILE
默认连接当前环境 run/net-mcp/control.sock。管理客户端可用 --socket 或 NET_MCP_CONTROL_SOCKET 显式连接受信服务端的绝对路径。
使用 --json 或 --format=json 输出一份结构化结果。签发和轮换令牌时还需 --out 私有目录内的新文件绝对路径。
audit export 默认逐行输出 JSON。change approve 始终在本机终端显示计划并要求人工输入摘要。
`

func runControl(ctx context.Context, args []string, out io.Writer) error {
	jsonMode := querycli.JSONRequested(args)
	req, socket, err := controlOptions(ctx, args, jsonMode)
	if jsonMode {
		return runControlJSON(ctx, out, socket, req, args[0], err)
	}
	if errors.Is(err, flag.ErrHelp) {
		if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
			return printTopic(out, args[0], args[1])
		}
		return printTopic(out, args[0])
	}
	if err != nil {
		return err
	}
	if req.Action == "change.issue-token" {
		return receiveServiceToken(ctx, socket, req)
	}
	if req.Action == "change.approve" {
		return approveControl(ctx, socket, req, out)
	}
	if req.Action == "audit.export" {
		return exportControl(ctx, socket, req, out)
	}
	reply, err := controlRPC(ctx, socket, req)
	if err != nil {
		return err
	}
	if req.Action == "audit.show" {
		if len(reply.Events) != 1 {
			return errors.New("expected a single audit event")
		}
		return errors.Join(json.NewEncoder(out).Encode(reply.Events[0]))
	}
	return errors.Join(json.NewEncoder(out).Encode(reply)) //nolint:gosec // Issuance returns the new bearer once to the authorized management client.
}

func controlOptions(ctx context.Context, args []string, jsonMode bool) (controlRequest, string, error) {
	if len(args) < 2 || args[1] == "--help" || args[1] == "-h" ||
		len(args) == 3 && args[1] == "--json" && (args[2] == "--help" || args[2] == "-h") {
		return controlRequest{}, "", flag.ErrHelp
	}
	req, socket, err := parseControl(args, jsonMode)
	if err != nil {
		return req, "", fmt.Errorf("%w: %w", errControlArguments, err)
	}
	if socket == "" {
		planned, lookupErr := defaultControlPath(ctx)
		if lookupErr != nil {
			return req, "", fmt.Errorf("%w: %w", errControlConfig, lookupErr)
		}
		socket = planned
	} else if err := security.CheckEndpoint(socket); err != nil {
		return req, "", fmt.Errorf("%w: %w", errControlConfig, err)
	}
	if !filepath.IsAbs(socket) {
		return req, "", fmt.Errorf("%w: control socket path must be absolute", errControlConfig)
	}
	return req, socket, nil
}

func defaultControlPath(ctx context.Context) (string, error) {
	layout := processLayout()
	if layout.DataRoot() == "" {
		return "", errors.New("set HOME or GATEWORK_HOME")
	}
	profile, err := layout.ReadEnvironment(ctx, "", "")
	if err != nil {
		return "", err
	}
	return controlPath(layout, layout.EnvironmentName(profile), "")
}

func parseControl(args []string, jsonMode bool) (controlRequest, string, error) {
	r := controlRequest{Action: args[0] + "." + args[1]}
	f, socket, err := controlFlags(&r, jsonMode)
	if err != nil {
		return controlRequest{}, "", err
	}
	if err := f.Parse(args[2:]); err != nil {
		return r, "", fmt.Errorf("management flags: %w", err)
	}
	if f.NArg() != 0 || !validControlRequest(r, jsonMode) {
		return r, "", errors.New("invalid management arguments; see --help")
	}
	return r, *socket, nil
}

func validControlRequest(r controlRequest, jsonMode bool) bool {
	switch r.Action {
	case "token.issue", "token.rotate":
		return r.TTL > 0 && (r.Actor != "" || r.ID != "") && (!jsonMode || filepath.IsAbs(r.Output))
	case "change.issue-token":
		return r.ID != "" && filepath.IsAbs(r.Output)
	case "token.revoke", "change.approve":
		return r.ID != ""
	case "audit.show":
		return r.Filter.ID > 0
	case "audit.list", "audit.export":
		f := r.Filter
		return f.After >= 0 && f.Limit >= 1 && f.Limit <= 500 && (f.Until.IsZero() || !f.Since.After(f.Until))
	default:
		return r.Action == "token.list"
	}
}

func appendControlValue(values *[]string) func(string) error {
	return func(value string) error {
		if strings.TrimSpace(value) == "" {
			return errors.New("empty scope or capability")
		}
		*values = append(*values, value)
		return nil
	}
}

func parseControlTime(target *time.Time) func(string) error {
	return func(value string) error {
		t, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return fmt.Errorf("invalid timestamp: %w", err)
		}
		*target = t
		return nil
	}
}

func controlRPC(ctx context.Context, path string, r controlRequest) (controlReply, error) {
	var reply controlReply
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return reply, fmt.Errorf("control socket: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		return reply, fmt.Errorf("control deadline: %w", err)
	}
	if err := json.NewEncoder(conn).Encode(r); err != nil {
		return reply, controlExchangeError(r, fmt.Errorf("control request: %w", err))
	}
	if err := json.NewDecoder(io.LimitReader(conn, 64<<20)).Decode(&reply); err != nil {
		return reply, controlExchangeError(r, fmt.Errorf("control response: %w", err))
	}
	if reply.Error != "" || reply.Code != "" {
		return reply, controlReplyError(r, reply)
	}
	return reply, nil
}

func approveControl(ctx context.Context, socket string, r controlRequest, out io.Writer) error {
	review := controlRequest{Action: "change.review", ID: r.ID}
	reply, err := controlRPC(ctx, socket, review)
	if err != nil {
		return err
	}
	if reply.Change == nil || reply.Change.Plan.Digest == "" {
		return errors.New("missing reviewed plan")
	}
	// The registered script and targets go to the same terminal that collects
	// the decision. Escape controls so plan contents cannot rewrite the display.
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("%w: change approval requires a local terminal: %w", errControlApproval, err)
	}
	defer tty.Close()
	p := reply.Change.Plan
	if _, err = fmt.Fprintf(tty, "变更 %q\n账号 %q  Token %q\n模块 %q  动作 %q  原生计划 %q\n目标 %q\n", reply.Change.ID, reply.Change.Actor, reply.Change.TokenID, p.Module, p.Action, p.Reference, p.Targets); err != nil {
		return errors.Join(err)
	}
	for line := range strings.SplitSeq(p.Review, "\n") {
		if _, err = fmt.Fprintln(tty, strconv.Quote(line)); err != nil {
			return errors.Join(err)
		}
	}
	if _, err = fmt.Fprintf(tty, "核对以上完整计划后，输入摘要 %q 并回车：", p.Digest); err != nil {
		return errors.Join(err)
	}
	value, err := bufio.NewReader(io.LimitReader(tty, 256)).ReadString('\n')
	if err != nil || strings.TrimRight(value, "\r\n") != p.Digest {
		return errControlApproval
	}
	r.Digest = p.Digest
	if _, err = controlRPC(ctx, socket, r); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "已确认变更 %q\n", r.ID)
	return errors.Join(err)
}

func exportControl(ctx context.Context, socket string, r controlRequest, out io.Writer) error {
	encoder := json.NewEncoder(out)
	return visitAudit(ctx, socket, r, func(event security.Event) error { return encoder.Encode(event) })
}

func visitAudit(ctx context.Context, socket string, r controlRequest, emit func(security.Event) error) error {
	// Export requests are themselves audited. Bound the snapshot at startup
	// even when the requested end time lies in the future.
	now := time.Now().UTC()
	if r.Filter.Until.IsZero() || r.Filter.Until.After(now) {
		r.Filter.Until = now
	}
	for {
		reply, err := controlRPC(ctx, socket, r)
		if err != nil {
			return err
		}
		for _, event := range reply.Events {
			if event.ID <= r.Filter.After {
				return errors.New("audit export cursor did not advance")
			}
			if err = emit(event); err != nil {
				return fmt.Errorf("audit export: %w", err)
			}
			r.Filter.After = event.ID
		}
		if len(reply.Events) < r.Filter.Limit {
			return nil
		}
	}
}

// Reserve a new private file before consuming the one-shot approval. The
// destination is local to the CLI and never sent to the daemon.
func receiveServiceToken(ctx context.Context, socket string, r controlRequest) error {
	return receiveTokenFile(ctx, socket, r, nil)
}

func receiveTokenFile(ctx context.Context, socket string, r controlRequest, metadata *security.Token) (result error) {
	issued := false
	defer func() {
		if issued && result != nil {
			result = errors.Join(errControlUnconfirmed, result)
		}
	}()
	if !filepath.IsAbs(r.Output) || filepath.Clean(r.Output) != r.Output || security.ProtectedParent(r.Output) != nil {
		return fmt.Errorf("%w: token destination requires a protected absolute path", errControlArguments)
	}
	dir, err := os.OpenRoot(filepath.Dir(r.Output))
	if err != nil {
		return errors.Join(err)
	}
	defer dir.Close()
	info, err := dir.Stat(".")
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%w: token directory must be private", errControlArguments)
	}
	name := filepath.Base(r.Output)
	// Check predictable failures before consuming an approval. Only the
	// final hard link publishes the complete token, without replacement.
	if _, err := dir.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: token destination must be a new file", errControlArguments)
	}
	temp := ".net-mcp-token-" + rand.Text()
	f, err := dir.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.Join(err)
	}
	defer func() {
		if err := dir.Remove(temp); err != nil {
			result = errors.Join(result, errors.New("private token staging file cleanup failed"))
		}
	}()
	defer f.Close()
	reply, err := controlRPC(ctx, socket, r)
	if err != nil {
		return err
	}
	issued = true
	if metadata != nil {
		if reply.Token == nil || reply.Token.ID == "" || r.Action == "token.issue" && reply.Token.Actor != r.Actor || r.Action == "token.rotate" && reply.Token.ID == r.ID {
			return errors.New("missing issued token metadata")
		}
		*metadata = *reply.Token
	}
	if reply.Secret == "" {
		return errors.New("missing service token")
	}
	return publishToken(dir, info, f, temp, r.Output, reply.Secret)
}

func publishToken(dir *os.Root, info os.FileInfo, f *os.File, temp, output, secret string) error {
	// The open directory survives a rename. Verify that the requested path
	// still names it before writing, and verify the published inode below.
	current, err := os.Stat(filepath.Dir(output))
	if err != nil || !os.SameFile(info, current) || current.Mode().Perm()&0077 != 0 || security.ProtectedParent(output) != nil {
		return errors.New("token issued but destination changed; inspect the change and revoke before reissuing")
	}
	staged, err := f.Stat()
	if err != nil || !staged.Mode().IsRegular() || staged.Mode().Perm() != 0600 {
		return errors.New("token issued but staging file is not private; inspect the change and revoke before reissuing")
	}
	entry, err := dir.Lstat(temp)
	if err != nil || !os.SameFile(staged, entry) {
		return errors.New("token issued but staging file changed; inspect the change and revoke before reissuing")
	}
	if _, err = f.WriteString(secret); err != nil {
		return errors.Join(err)
	}
	if err = f.Sync(); err != nil {
		return errors.Join(err)
	}
	if err = f.Close(); err != nil {
		return errors.Join(err)
	}
	if err := dir.Link(temp, filepath.Base(output)); err != nil {
		return errors.New("token issued but file publication failed; inspect the change and revoke before reissuing")
	}
	published, err := os.Lstat(output)
	if err != nil || !os.SameFile(staged, published) || published.Mode().Perm() != 0600 {
		return errors.New("token issued but file identity unconfirmed; inspect the change and revoke before reissuing")
	}
	return nil
}

func controlFlags(r *controlRequest, jsonMode bool) (*flag.FlagSet, *string, error) {
	f := flag.NewFlagSet(r.Action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	socket := f.String("socket", os.Getenv("NET_MCP_CONTROL_SOCKET"), "local management socket")
	if jsonMode {
		f.Bool("json", false, "write a JSON document")
		f.Func("format", "output format (json)", func(v string) error {
			if v != "json" {
				return errControlArguments
			}
			return nil
		})
		if r.Action == "token.issue" || r.Action == "token.rotate" {
			f.StringVar(&r.Output, "out", "", "exclusive token destination")
		}
	}
	switch r.Action {
	case "token.issue":
		f.StringVar(&r.Actor, "actor", "", "token owner")
		f.Func("module", "permitted module (repeatable)", appendControlValue(&r.Limits.Modules))
		f.Func("permission", "permitted operation class (repeatable)", appendControlValue(&r.Limits.Permissions))
		f.Func("field", "plaintext Fabric field (repeatable)", appendControlValue(&r.Limits.Fields))
		f.Func("scope", "device selector clause (repeatable)", appendControlValue(&r.Limits.Scope))
		f.DurationVar(&r.TTL, "ttl", 30*24*time.Hour, "token lifetime")
	case "token.rotate":
		f.StringVar(&r.ID, "id", "", "token ID")
		f.DurationVar(&r.TTL, "ttl", 30*24*time.Hour, "new lifetime")
	case "change.issue-token":
		f.StringVar(&r.ID, "id", "", "approved change ID")
		f.StringVar(&r.Output, "out", "", "exclusive token destination")
	case "token.revoke", "change.approve":
		f.StringVar(&r.ID, "id", "", "token or change ID")
	case "audit.list", "audit.export":
		f.StringVar(&r.Filter.Actor, "actor", "", "actor")
		f.StringVar(&r.Filter.Device, "device", "", "device")
		f.StringVar(&r.Filter.ChangeID, "change", "", "change ID")
		f.Func("since", "start time RFC3339", parseControlTime(&r.Filter.Since))
		f.Func("until", "end time RFC3339", parseControlTime(&r.Filter.Until))
		f.Int64Var(&r.Filter.After, "after", 0, "exclusive event ID")
		f.IntVar(&r.Filter.Limit, "limit", 100, "events per page")
	case "audit.show":
		f.Int64Var(&r.Filter.ID, "id", 0, "audit event ID")
	case "token.list":
	default:
		return nil, nil, errors.New("unknown management command; see --help")
	}
	return f, socket, nil
}
