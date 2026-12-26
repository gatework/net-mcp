package netdisco

import (
	"context"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/operator"
)

func environmentQuery(run query) query {
	return func(ctx context.Context, a scope, args object) (object, error) {
		if !a.unrestricted {
			return nil, operator.ErrDenied
		}
		return run(ctx, a, args)
	}
}

func (s *Service) administrativeReads() []operator.Operation {
	ops := []operator.Operation{
		s.read("statistics", "查询环境内最近一次 Netdisco 全局统计。", input(object{}), operator.ResultSchemaFor[sdk.Statistics](), environmentQuery(s.statistics)),
	}
	if s.management.admin != nil {
		status := input(object{"since": object{"type": "string", "pattern": "^[0-9]{1,9}[mhd]$"}})
		jobs := input(object{"device": jobFilter(45), "action": jobFilter(64), "backend": jobFilter(128), "port": jobFilter(256), "status": jobFilter(32), "username": jobFilter(128), "userip": jobFilter(45), "limit": listLimit()})
		ops = append(ops,
			s.read("queue.status", "查询队列全局计数，可选最近时间窗口。", status, operator.ResultSchemaFor[sdk.QueueStatus](), environmentQuery(s.queueStatus)),
			s.read("queue.backends", "列出后台跳过记录中的实例。", input(object{"limit": listLimit()}), operator.ResultSchemaFor[page[string]](), environmentQuery(s.backends)),
			s.read("queue.jobs", "按条件查询作业状态。受限访问必须提供设备地址。", jobs, operator.ResultSchemaFor[page[jobSummary]](), s.queueJobs),
			s.read("user.list", "列出当前环境账号角色与令牌状态，省略凭据和令牌提示。", input(object{"limit": listLimit()}), operator.ResultSchemaFor[page[userSummary]](), environmentQuery(s.users)),
		)
	}
	return operator.DeclareAccess(ops, []operator.AccessGroup{
		{Effect: "collect", Permission: "online_read", Scope: "environment", Names: "statistics"},
		{Effect: "collect", Permission: "netdisco_queue_read", Scope: "environment", Names: "queue.status queue.backends"},
		{Effect: "collect", Permission: "netdisco_queue_read", Scope: "device_filter", Names: "queue.jobs"},
		{Effect: "collect", Permission: "netdisco_user_read", Scope: "environment", Names: "user.list"},
	})
}

func (s *Service) statistics(ctx context.Context, _ scope, _ object) (object, error) {
	result, err := s.reader.Statistics(ctx)
	if err != nil {
		return nil, err
	}
	return observation(result), nil
}

func (s *Service) queueStatus(ctx context.Context, _ scope, args object) (object, error) {
	status, err := s.management.admin.Queue.Status(ctx, value(args, "since"))
	if err != nil {
		return nil, err
	}
	return observation(status), nil
}

func (s *Service) backends(ctx context.Context, _ scope, args object) (object, error) {
	rows, err := s.management.admin.Queue.Backends(ctx)
	if err != nil {
		return nil, err
	}
	p := newPage[string](args)
	for _, row := range rows {
		if !p.add(row) {
			break
		}
	}
	return observation(p), nil
}

type jobSummary struct {
	Job      int64   `json:"job"`
	Device   *string `json:"device"`
	Port     *string `json:"port"`
	Action   *string `json:"action"`
	Status   *string `json:"status"`
	Backend  *string `json:"backend"`
	Entered  *string `json:"entered"`
	Started  *string `json:"started"`
	Finished *string `json:"finished"`
}

// Netdisco's Perl filters treat the literal string "0" as absent.
func jobFilter(length int) object {
	schema := text(length)
	schema["not"] = object{"const": "0"}
	return schema
}

func (s *Service) queueJobs(ctx context.Context, a scope, args object) (object, error) {
	for _, filter := range args {
		if filter == "0" {
			return nil, operator.ErrArguments
		}
	}
	p := newPage[jobSummary](args)
	opts := sdk.JobFilter{
		Limit: new(p.Limit + 1), Port: value(args, "port"), Action: value(args, "action"), Backend: value(args, "backend"),
		Status: value(args, "status"), Username: value(args, "username"), UserIP: value(args, "userip"),
	}
	if raw := value(args, "device"); raw != "" {
		ip, err := a.target(raw)
		if err != nil {
			return nil, err
		}
		opts.Device = ip.String()
	} else if !a.unrestricted {
		return nil, operator.ErrDenied
	}
	rows, err := s.management.admin.Queue.Jobs(ctx, opts)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if opts.Device != "" && addr(field(r.Device)).String() != opts.Device {
			continue
		}
		if !p.add(jobSummary{Job: r.Job, Device: r.Device, Port: r.Port, Action: r.Action, Status: r.Status, Backend: r.Backend, Entered: r.Entered, Started: r.Started, Finished: r.Finished}) {
			break
		}
	}
	return observation(p), nil
}

type userSummary struct {
	Username    string `json:"username"`
	Admin       bool   `json:"admin"`
	PortControl bool   `json:"port_control"`
	TokenOnly   bool   `json:"token_only"`
	HasToken    bool   `json:"has_token"`
	Permanent   bool   `json:"permanent"`
}

func (s *Service) users(ctx context.Context, _ scope, args object) (object, error) {
	rows, err := s.management.admin.Users.List(ctx)
	if err != nil {
		return nil, err
	}
	p := newPage[userSummary](args)
	for _, r := range rows {
		if !p.add(userSummary{Username: r.Username, Admin: r.IsAdmin, PortControl: r.CanControlPorts, TokenOnly: r.IsTokenAuthOnly, HasToken: field(r.TokenHint) != "", Permanent: r.IsTokenPermanent}) {
			break
		}
	}
	return observation(p), nil
}
