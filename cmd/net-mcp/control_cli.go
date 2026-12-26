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

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/bootstrap"
)

const controlUsage = `net-mcp token issue --actor USER [--module MODULE] [--permission PERMISSION] [--scope SELECTOR] [--ttl 720h]
net-mcp token list
net-mcp token rotate --id TOKEN_ID [--ttl 720h]
net-mcp token revoke --id TOKEN_ID
net-mcp audit list|export [--actor USER] [--device DEVICE] [--change CHANGE_ID] [--since RFC3339] [--until RFC3339] [--after EVENT_ID]
net-mcp audit show --id EVENT_ID
net-mcp change approve --id CHANGE_ID
net-mcp change issue-token --id CHANGE_ID --out ABSOLUTE_FILE
所有命令可用 --socket PATH 或 NET_MCP_CONTROL_SOCKET 指定本机管理套接字。
`

func runControl(ctx context.Context, args []string, out io.Writer) error {
	if len(args) < 2 || args[1] == "--help" || args[1] == "-h" {
		_, err := io.WriteString(out, controlUsage)
		return errors.Join(err)
	}
	req, socket, err := parseControl(args)
	if errors.Is(err, flag.ErrHelp) {
		_, err = io.WriteString(out, controlUsage)
		return errors.Join(err)
	}
	if err != nil {
		return err
	}
	if socket == "" {
		socket, err = defaultControlPath(ctx)
		if err != nil {
			return err
		}
	}
	if !filepath.IsAbs(socket) {
		return errors.New("control socket path must be absolute")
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

func defaultControlPath(ctx context.Context) (string, error) {
	home, _ := os.UserHomeDir()
	layout := bootstrap.Env{App: "net-mcp", Home: home, Environ: bootstrap.Environ(os.Environ())}
	if layout.DataRoot() == "" {
		return "", errors.New("set HOME, GATEWORK_DATA_HOME or NET_MCP_CONTROL_SOCKET")
	}
	profile, err := layout.ReadEnvironment(ctx, "", "")
	if err != nil {
		return "", err
	}
	return filepath.Join(layout.ToolDir(layout.EnvironmentName(profile)), "control.sock"), nil
}

func parseControl(args []string) (controlRequest, string, error) {
	r := controlRequest{Action: args[0] + "." + args[1]}
	f := flag.NewFlagSet(r.Action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	socket := f.String("socket", os.Getenv("NET_MCP_CONTROL_SOCKET"), "local management socket")
	switch r.Action {
	case "token.issue":
		f.StringVar(&r.Actor, "actor", "", "token owner")
		f.Func("module", "permitted module (repeatable)", appendControlValue(&r.Limits.Modules))
		f.Func("permission", "permitted operation class (repeatable)", appendControlValue(&r.Limits.Permissions))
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
		return r, "", errors.New("unknown management command; see --help")
	}
	if err := f.Parse(args[2:]); err != nil {
		return r, "", fmt.Errorf("management flags: %w", err)
	}
	if f.NArg() != 0 || (r.Action == "change.issue-token" && (r.ID == "" || !filepath.IsAbs(r.Output))) || (r.Action == "token.issue" && r.Actor == "") ||
		((r.Action == "token.revoke" || r.Action == "token.rotate" || r.Action == "change.approve") && r.ID == "") ||
		(r.Action == "audit.show" && r.Filter.ID <= 0) || (r.Action == "audit.list" || r.Action == "audit.export") && (r.Filter.After < 0 || r.Filter.Limit < 1 || r.Filter.Limit > 500) ||
		(r.Action == "token.rotate" || r.Action == "token.issue") && r.TTL <= 0 {
		return r, "", errors.New("invalid management arguments; see --help")
	}
	return r, *socket, nil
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
		return reply, fmt.Errorf("control request: %w", err)
	}
	if err := json.NewDecoder(io.LimitReader(conn, 64<<20)).Decode(&reply); err != nil {
		return reply, fmt.Errorf("control response: %w", err)
	}
	if reply.Error != "" {
		return reply, errors.New(reply.Error)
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
		return fmt.Errorf("change approval requires a local terminal: %w", err)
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
		return errors.New("approval was not confirmed")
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
			if err = encoder.Encode(event); err != nil {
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
func receiveServiceToken(ctx context.Context, socket string, r controlRequest) (result error) {
	if !filepath.IsAbs(r.Output) || filepath.Clean(r.Output) != r.Output || security.ProtectedParent(r.Output) != nil {
		return errors.New("token destination requires a protected absolute path")
	}
	dir, err := os.OpenRoot(filepath.Dir(r.Output))
	if err != nil {
		return errors.Join(err)
	}
	defer dir.Close()
	info, err := dir.Stat(".")
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return errors.New("token directory must be private")
	}
	name := filepath.Base(r.Output)
	// Check predictable failures before consuming an approval. Only the
	// final hard link publishes the complete token, without replacement.
	if _, err := dir.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		return errors.New("token destination must be a new file")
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
	if reply.Secret == "" {
		return errors.New("missing service token")
	}
	// The open directory survives a rename. Verify that the requested path
	// still names it before writing, and verify the published inode below.
	current, err := os.Stat(filepath.Dir(r.Output))
	if err != nil || !os.SameFile(info, current) || current.Mode().Perm()&0077 != 0 || security.ProtectedParent(r.Output) != nil {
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
	if _, err = f.WriteString(reply.Secret); err != nil {
		return errors.Join(err)
	}
	if err = f.Sync(); err != nil {
		return errors.Join(err)
	}
	if err = f.Close(); err != nil {
		return errors.Join(err)
	}
	if err := dir.Link(temp, name); err != nil {
		return errors.New("token issued but file publication failed; inspect the change and revoke before reissuing")
	}
	published, err := os.Lstat(r.Output)
	if err != nil || !os.SameFile(staged, published) || published.Mode().Perm() != 0600 {
		return errors.New("token issued but file identity unconfirmed; inspect the change and revoke before reissuing")
	}
	return nil
}
