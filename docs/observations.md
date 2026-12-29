# Netdisco、Zabbix 与联合诊断

## 一套操作，三个入口

`make build` 生成 `bin/net-mcp`、`bin/netdisco` 和 `bin/zabbix`。独立命令和 `net-mcp query` 都读取同一份操作声明。个人模式在本机调用 SDK，托管模式用 MCP 的 Streamable HTTP 客户端访问指定模块。独立命令无须启动守护进程、安装 Motor 或连接业务数据库。

| 目标 | CLI | MCP |
|---|---|---|
| 交换机上次发现、端口、终端 | `netdisco device get`、`netdisco port get`、`netdisco node locate` | `netdisco_device_get`、`netdisco_port_get`、`netdisco_node_locate` |
| 主机与接口 | `zabbix host search`、`zabbix host get`、`zabbix interface list` | `zabbix_host_search`、`zabbix_host_get`、`zabbix_interface_list` |
| 监控项与告警 | `zabbix item search`、`zabbix item get`、`zabbix problem list`、`zabbix event list` | `zabbix_item_search`、`zabbix_item_get`、`zabbix_problem_list`、`zabbix_event_list` |
| 速率 | `zabbix traffic`、`zabbix traffic batch` | `zabbix_traffic`、`zabbix_traffic_batch` |
| 绑定与候选项 | `net-mcp query assurance binding check`、`net-mcp query assurance binding candidates` | `assurance_binding_check`、`assurance_binding_candidates` |
| 端口与用户接入 | `net-mcp diagnose port`、`net-mcp diagnose endpoint` | `assurance_port_observe`、`assurance_endpoint_locate` |
| 联合流量 | `net-mcp query assurance port traffic` | `assurance_port_traffic` |
| 显式保存、列出、回读 | `net-mcp query <模块> refresh`、`collections`、`model` | `<模块>_refresh`、`<模块>_collections`、`<模块>_model` |
| 比较两个联合批次 | `net-mcp evidence compare` | `assurance_compare` |

表中工具名用于模块端点。统一端点 `/mcp` 直接提供两个联合诊断入口，其他操作可用 `netops_operation_search` 检索并按返回的入口调用。`tools/list` 和 `gatework://capabilities/<模块>` 均按当前权限投影。更换权限后重新获取目录。

## 个人配置

以下示例在个人账号下使用 `~/.gatework/environments/lab/`，在空根目录先运行 `netops settings init --environment lab`，再核对 `config/environment.yml` 中的 `inventory: inventory.yml`。建议使用专门目录，目录权限 `0700`，私有文件 `0600`，只读令牌按服务分别签发。配置路径按 `--config`、`NET_MCP_CONFIG`、当前环境的 `config/net-mcp.yml` 依次选取，且必须位于该环境的 `config/`。引用文件的相对路径从该清单所在目录解析。YAML 仅允许单文档，未知字段、重复标识和环境不一致会被拒绝。

示例中的域名、设备地址、ID、绝对路径和令牌都需按实际安装替换。令牌是 YAML 字符串，不会做环境变量或命令替换。`net-mcp.yml` 只保存引用。

```yaml
version: 1
netdisco: ../secrets/providers/netdisco.yml
zabbix: ../secrets/providers/zabbix.yml
bindings: net-mcp/bindings.yml
```

`config/inventory.yml` 使用 Gatework 的设备清单格式。

```yaml
devices:
  - {id: sw1, mgmt: 192.0.2.10, site: west, platform: cisco_nxos}
```

`secrets/providers/netdisco.yml` 的 URL 指向安装根目录。使用租户时另填 `tenant`。个人配置不接受 `management` 或 `discovery`。

```yaml
environment: lab
url: https://netdisco.example.org
read_token: REPLACE_WITH_NETDISCO_READ_TOKEN
inventory: ../../config/inventory.yml
scope: ["site=west"]
```

`secrets/providers/zabbix.yml` 选择对应的 API 主次版本 `"7.4"` 或 `"8.0"`。个人模式下两个来源各自指定范围，指向同一份设备清单。相对路径从提供方文件所在目录开始解析。联合操作取两者交集。

```yaml
environment: lab
url: https://zabbix.example.org/api_jsonrpc.php
version: "7.4"
read_token: REPLACE_WITH_ZABBIX_READ_TOKEN
inventory: ../../config/inventory.yml
scope: ["site=west"]
```

`config/net-mcp/bindings.yml` 用清单设备 ID 和规范端口名作为业务键。Netdisco 用管理 IP 和原始端口名，Zabbix 用主机 ID、ifIndex 与精确监控项 ID。将 ID 写成字符串可以保留超出 JavaScript 精确整数范围的值。

```yaml
version: 1
environment: lab
max_join_skew: 5m
bindings:
  - device_id: sw1
    port: Ethernet1/1
    netdisco: {address: 192.0.2.10, port: Eth1/1}
    zabbix:
      host_id: "10624"
      if_index: 10101
      items:
        oper_status: "42001"
        inbound_bps: "42002"
        outbound_bps: "42003"
```

`max_join_skew` 是此环境的端口联合判断时间窗。在绑定文件顶层配置，省略时为 `5m`，允许 `1s` 至 `1h` 的 Go 时长，重启会话生效。修改前请确认两套系统的轮询周期和时钟同步情况。此值只限制 Netdisco 发现与 Zabbix `oper_status` 采样的绝对时差，不改变单源的一小时时效、流量时间窗或其他模块的策略。

先核对清单、主机和 ifIndex。若还没有流量项 ID，可先省略相应方向，使用 `binding candidates` 查收发速率候选项，再人工填写。搜索结果不会自动生效。一个主机只对应一个清单设备，每个主机内的 ifIndex 和每个监控项 ID 只能绑定一次。当前识别 `net.if.status[ifOperStatus.N]`、`net.if.in[ifInOctets.N]`、`net.if.out[ifOutOctets.N]` 以及收发的 `ifHCInOctets`、`ifHCOutOctets` 形式。N 必须与绑定一致。自定义模板须先适配并测试，不能凭名称猜测方向。

可只配置 Netdisco 在线读取。启用它的证据功能需填写绑定，单源可以省略绑定中的 `zabbix` 段。单独启用 Zabbix 时沿用设备和端口映射，不需 Netdisco 凭据。主机搜索只返回获准设备已绑定的主机，监控项搜索返回该主机可见的速率候选，读取值和流量要求监控项已绑定。

```sh
export GATEWORK_HOME="$HOME/.gatework" GATEWORK_ENVIRONMENT=lab
net-mcp config validate --json
net-mcp config show --json
netdisco device get --device 192.0.2.10 --json
netdisco port get --device 192.0.2.10 --port Eth1/1 --format=json
zabbix host search --query leaf --json
zabbix item search --host-id 10624 --query Ethernet --json
zabbix traffic batch --host-id 10624 --item-ids 42002,42003 --since 1h --json
net-mcp query assurance binding candidates --device sw1 --port Ethernet1/1 --json
net-mcp diagnose port --device sw1 --port Ethernet1/1 --since 1h --json
net-mcp diagnose endpoint --ip 198.51.100.7 --json
net-mcp --catalog assurance
```

`config show` 只给出模块开关和 profile 名。`config validate` 进行本地结构、清单和绑定检查，在线身份由 `binding check` 核验。最后一条命令在标准输入输出上运行 MCP，也可选择 `zabbix` 或 `netdisco`。个人 stdio 不注册 `refresh`，需要保存时显式使用 CLI。不同账号分开设置数据目录，个人模式拒绝部署凭据环境和含服务安全库的数据根。

## 托管服务

在独立服务根下的 `config/net-mcp.yml` 追加 `policy: net-mcp/policy.yml`，两个提供方文件移除 `inventory` 和 `scope`。使用环境内的 `config/environment.yml` 指定设备清单，服务端的身份、权限和目标范围由策略、令牌和部署上限共同决定。

```yaml
inventory: inventory.yml
```

`config/net-mcp/policy.yml` 的示例只授权西区读取。按部署实际补充维护人员、独立账号和令牌范围，参见 [HTTP 部署](../README.md#生产-http-服务)。

```yaml
environment: lab
actors:
  noc:
    - role: viewer
      modules: [netdisco, zabbix, assurance]
      scope: ["site=west"]
```

```sh
export GATEWORK_HOME=/srv/gatework GATEWORK_ENVIRONMENT=lab
net-mcp serve --listen 127.0.0.1:8080
```

- `/mcp/netdisco` 沿用已有工具和审批边界。`/mcp/zabbix` 仅接入已审查的查询，联合诊断从 `/mcp/assurance` 访问。单独的 `--netdisco-config`、`--zabbix-config`、`--bindings`、`--policy` 可覆盖清单对应路径，目录约束与清单一致。证据保存在所选环境的 `data/observations/net-mcp/`。
- `read` 允许历史读取，`online_read` 允许在线查询。保存还需 `--allow collect` 及相应的 `collect` 授权。联合操作逐设备核对三个模块的对应权限。`collect` 也会影响其他模块，部署时为令牌设置最小模块和权限范围。仅在可信环境中开启。
- 清单每次重新读取并按内容摘要复用解析结果，缺失、重复或非法时停止授权。服务端和长期 stdio 的来源、凭据及绑定在启动时加载，更换后重启会话。Web 服务仍按请求核对访问策略。SDK 不读取配置文件或设置全局日志器。

如需定期保存联合诊断，可将以下独立账号加到现有 `actors` 映射下。这里使用 `admin` 是因为 `viewer` 只接受两种读权限。显式的 `permissions` 限制该账号只读和取证，不能提交设备写入。配合服务的 `--allow collect` 使用，签发令牌时将权限和范围也限定在该集合内。原有 `noc` 读者可以回读西区证据，不能执行刷新。

```yaml
  collector:
    - role: admin
      modules: [netdisco, zabbix, assurance]
      permissions: [read, online_read, collect]
      scope: ["site=west"]
```

客户端可仅保留下面这份 `net-mcp.yml`。`profiles` 的值是服务根地址。由调用环境私下提供 `NET_MCP_BEARER_TOKEN`。托管失败时不会回退为本机直连，历史数据也保存在服务端。

```yaml
version: 1
profiles:
  noc: https://mcp.example.org
```

```sh
zabbix host get --profile noc --host-id 10624 --json
net-mcp diagnose port --profile noc --device sw1 --port Ethernet1/1 --json
```

## 证据与返回值

普通查询访问上游数据库，不启动设备发现，也不自动写入本地批次。`refresh` 从上游读取一个明确绑定的端口，原子保存新的不可变批次。各模块的 `collections`、`model` 和联合 `compare` 只读私有 SQLite，重启后仍需对应的本地配置与授权，无须上游可用。不会在查询失败后静默退回旧数据。

```sh
net-mcp query assurance refresh --device sw1 --port Ethernet1/1 --since 1h --json
net-mcp evidence list --json
net-mcp evidence show --collection-id "$FIRST" --json
net-mcp evidence compare --collection-id "$FIRST" --other-id "$SECOND" --json
```

刷新成功落库后，`next_actions` 提供按新批次读取的 `model` 操作。比较返回两个批次的回读操作，列表有下一页时返回携带 `before` 的 `collections`。继续操作仍需授权，且只读本地证据。历史不可见或不存在时不会披露成员。数据库读取故障应当处理，不能将其解释成空目录。

比较时按先旧后新传入。若取证时间倒序、相同或缺失，保留传入顺序并标记 `partial` 和 `comparison_out_of_order`。`assessment_changed` 仅表示两次状态标签不同。任一端判定不足或冲突时需要复核，采集存在缺口时先看 `issues`。`problems_before` 和 `problems_after` 为 `null` 表示无法确认总数，例如主机未监控、无有效触发器或告警范围不完整。只有确认覆盖且未发现问题时才返回 0。

使用两次刷新返回的 `result.collection_id` 作为 `FIRST` 和 `SECOND`。`collections` 每页最多 20 条，`--before` 使用上一页末条可见 ID。保存内容是投影后的状态、窗口、问题、采样和完整度标记，不含请求凭据或原始报文。读取校验持久化摘要、环境、模块、来源、绑定、设备身份、保存时的设备标签和当前授权。绑定或来源变化后旧批次可能无法读取。没有自动清理任务，按环境备份并规划磁盘容量。

| 字段 | 解释 |
|---|---|
| `schema`、`status` | 版本化结果与操作状态。判断成功同时检查 `issues` 和各条结果。 |
| `evidence[].mode` | 新操作分别标记 `online` 与 `historical`。`queried_at` 为请求时间，历史批次内部保留原取证时间。 |
| `result.assessment` | 两端新鲜且可核对时报告 `observed_up`、`observed_down` 或 `conflicting_states`。单源报告 `single_source`。证据不够时为 `insufficient_evidence`。 |
| `last_discover`、`observed_at` | 上次发现与各监控项的独立采样时间。缺少时区、未来时间和超过一小时的记录不能证明当前状态。 |
| `current_bps`、`peak_bps` | 速率单位为 bit/s。`null` 表示未知，0 为观测到的零。峰值只涵盖已获取数据。检查每项 `status`、`error_code`、`missing`、`stale`、`future` 和截断标记。 |

即使两端记录都在一小时内，若时差大于 `max_join_skew`，网关也会返回 `partial`、`insufficient_evidence` 和 `source_time_skew`，保留双方数据和各自的时间。恰好达到上限仍可比较。监控速率和告警时间不能替代状态采样时间。

历史读取和比较按原采样时间检查已保存的联合判断。收紧时间窗时，旧判断可能降级。放宽时间窗不会把原本证据不足的结果升级为有效结论。读取不会写回旧批次、用当前时间判定历史过期或重新连接上游。回滚到不支持此配置的版本前，先从绑定文件中移除 `max_join_skew`，并注意旧版本不会执行联合时差检查。

默认事件和流量窗口为最近一小时。可传 `--since 30m` 或同时给出 `--from`、`--till` 的 Unix 秒，最长 31 天。开放问题包含更早发生的未恢复告警。主机告警一次最多覆盖 64 项，超出时用 `--port` 缩小范围。流量批量查询一次可查询同一主机最多 64 个已绑定速率项，图表投影最多保留合计 240 点。`points_truncated` 与上游截断分别报告。缺少触发器、跨选择范围的告警、部分来源失败都会留下缺口。端口一致也不能单独证明业务可用。

终端定位要求精确 IP 或 MAC 二选一。地址绑定和交换机位置需分别满足活跃与时效要求。多位置、上联、过期和未显式绑定的结果只供复核，不会据此发起监控项关联。

`--json` 或 `--format=json` 将单个 JSON 文档写入 stdout，诊断日志写 stderr。默认使用 `gatework.operation.v2`，通过 `operation`、`result_version` 确认载荷，通过 `request_id` 关联日志。JSON 退出码为 0 成功、1 部分结果或失败或拒绝、2 参数或配置错误、3 存在发现、4 需复核或人工处理、130 已中断。旧脚本须按 v2 更新，详见[升级示例](migration.md)。`GATEWORK_LOG_LEVEL` 控制本地操作日志。自动化消费 `result`、`issues`、`next_actions`，避免解析文本输出。管理命令新增 JSON 模式，令牌签发和轮换要求 `--out` 指向私有目录中的全新绝对路径。审批仍要求人工终端。`audit export` 默认继续输出 JSON Lines，显式 JSON 汇总上限为 64 MiB。
