package netdisco

import (
	"context"
	"encoding/json"

	"github.com/gatework/net-mcp/internal/netdiscochange"
	"github.com/gatework/netops/v2/operator"
)

type managementRoute struct {
	action      netdiscochange.Action
	description string
	in          object
}

func prepareInput(props object, required ...string) object {
	props["request_id"] = object{"type": "string", "pattern": "^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$"}
	props["device_id"] = object{"type": "string", "pattern": "^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,127}$"}
	return input(props, append(required, "device_id", "request_id")...)
}

func importInput(nodes bool) object {
	row := input(object{"mac": text(17), "ip": text(45), "dns": text(253)}, "mac", "ip")
	key := "arps"
	if nodes {
		key = "nodes"
		row = input(object{"mac": text(17), "port": text(256), "vlan": boundedInt(0, 4095)}, "mac", "port", "vlan")
	}
	return prepareInput(object{key: object{"type": "array", "items": row, "minItems": 1, "maxItems": maxLimit}}, key)
}

func (s *Service) managementRoutes() []managementRoute {
	var routes []managementRoute
	m := s.management
	if m.user != nil {
		user := input(object{"username": text(128), "request_id": object{"type": "string", "pattern": "^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$"}}, "username", "request_id")
		routes = append(routes,
			managementRoute{netdiscochange.ActionTokenIssue, "为已配置的服务账号准备令牌签发，审批后仅在管理主机领取。", user},
			managementRoute{netdiscochange.ActionTokenRevoke, "撤销指定服务账号当前的令牌。", user})
	}
	if s.inventory == "" {
		return routes
	}
	if m.queue != nil {
		del := prepareInput(object{"action": text(64), "backend": text(128)})
		del["anyOf"] = []any{object{"required": []string{"action"}}, object{"required": []string{"backend"}}}
		routes = append(routes, managementRoute{netdiscochange.ActionQueueDelete, "按单设备和动作或后台删除队列任务，可能同时删除多个动作的整条跳过记录。", del})
	}
	if !m.bodyVerified {
		return routes
	}
	if m.queue != nil && m.singleDevice {
		routes = append(routes,
			managementRoute{netdiscochange.ActionMACSuck, "为单台清单设备提交 MAC 采集。", prepareInput(object{})},
			managementRoute{netdiscochange.ActionARPNip, "为单台清单设备提交 ARP 采集。", prepareInput(object{})})
	}
	if m.importer != nil && m.singleDevice {
		routes = append(routes,
			managementRoute{netdiscochange.ActionImportNodes, "向单台设备导入端口、VLAN 与 MAC 记录。", importInput(true)},
			managementRoute{netdiscochange.ActionImportARPs, "向单台设备导入 IP 和 MAC 关联。", importInput(false)})
	}
	if m.field != nil && len(m.fields) > 0 {
		routes = append(routes, managementRoute{netdiscochange.ActionFieldWrite, "更新一个白名单自定义字段并回读验证。", prepareInput(object{"field": text(64), "port": text(256), "value": text(512)}, "field", "value")})
	}
	return routes
}

// ManagementOperations exposes only the fixed routes enabled by the server.
// The actor supplies data, never an operation ID, job spec or credential.
func (s *Service) ManagementOperations(call func(ctx context.Context, action, phase, ref string) (object, error)) []operator.Operation {
	if s.personal != nil || call == nil {
		return nil
	}
	var ops []operator.Operation
	for _, route := range s.managementRoutes() {
		for _, phase := range []string{"prepare", "execute", "verify"} {
			if phase == "execute" && route.action == netdiscochange.ActionTokenIssue {
				continue
			}
			name := route.action.String() + ".change." + phase
			in := input(object{"change_id": object{"type": "string", "pattern": "^[0-9a-f]{32}$"}}, "change_id")
			effect, desc := "deploy", "执行已批准的变更，仅消费一次授权。"
			switch phase {
			case "prepare":
				in, desc = route.in, "准备审批。"+route.description
			case "verify":
				effect, desc = "verify", "核对本人的 "+route.action.String()+" 变更记录及可用证据。"
			}
			op := operator.Operation{ID: module + "." + name, Description: desc, Effect: effect, InputSchema: in, OutputSchema: operator.ResultSchemaFor[changeInfo](),
				Invoke: func(ctx context.Context, args object) (object, error) {
					ref := value(args, "change_id")
					if phase == "prepare" {
						data, err := json.Marshal(object{"input": args})
						if err != nil {
							return nil, operator.ErrArguments
						}
						ref = string(data)
					}
					ctx, cancel := context.WithTimeout(ctx, queryTimeout)
					defer cancel()
					return call(ctx, route.action.String(), phase, ref)
				}}
			group := operator.AccessGroup{Effect: effect, Permission: route.action.Permission(), Scope: "change", Names: name}
			ops = append(ops, operator.DeclareAccess([]operator.Operation{op}, []operator.AccessGroup{group})[0])
		}
	}
	return ops
}
