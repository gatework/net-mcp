package server

const wirelessRouting = " 查 lab 或其他环境的最新无线运行快照时，先用 wireless_snapshot_list 枚举，再用 wireless_snapshot_show 比较相同控制器范围的成员观测时间。报告选用的快照 ID、时间与缺测成员。列表顺序和摘要大小不能表示新旧。时间缺失、持平或交错时列出候选。将选定 ID 传给后续每个查询。定位终端用 wireless_find、wireless_client，认证用 wireless_auth。查重复 IP、地址冲突和多个终端争用地址时用 wireless_conflicts。仅在用户要求实时观测且具备采集授权时联机。离线处置设计用 wireless_change_plan 和 wireless_change_show。"

var wirelessWorkflows = []workflowPrompt{
	{"wireless_evidence", "选择无线运行证据", "scope", "控制器范围、快照 ID 或工件目录", "用 wireless_snapshot_list 和 wireless_snapshot_show 核对同范围的成员、观测时间和采集结果。给出快照 ID，注明超时的控制器与无法核实的维度。需要导入回显时先用 wireless_cache_import_preview 核对工件。需要新观测时先用 wireless_collect_preview 确认控制器和命令范围，再按采集授权使用 wireless_collect。"},
	{"wireless_station", "定位终端并核对认证", "target", "终端 IP、MAC 或账号", "在同一快照用 wireless_find 找候选，遇到多个 MAC 时逐项列出。用 wireless_client 核实控制器、AP、SSID、射频、信道和接入 VLAN，用 wireless_auth 匹配同一 MAC 的认证方式和授权 VLAN。用 wireless_conflicts 查有争议的 IP。记录证据对应的观测时间。"},
	{"wireless_radio", "排查 AP、射频与漫游", "target", "AP、终端或有问题的频段", "用 wireless_ap 查 AP 状态与弱信号终端，用 wireless_rf 查频段、信道和利用率。用 wireless_roam 核对同一 MAC 的漫游轨迹与时间窗。固定快照缺少该终端轨迹时说明缺项。"},
	{"wireless_health_watch", "巡检与采样", "scope", "控制器范围、巡检条件或采样轮数", "离线巡检用 wireless_health 和 wireless_status，列出触发规则、跳过项和观测时间。要求采样时用 wireless_watch，经 HTTP 默认立即采一轮，传入正整数 rounds 可执行多轮，取消请求即停止。汇报完成与失败轮数。经 stdio 启动的任务用返回的票据查询状态或取消。"},
	{"wireless_station_change", "设计与复核终端处置", "request", "处置动作、目标、目标文件或已有回执", "先用 wireless_find、wireless_client 或 wireless_block_list 确认控制器和终端。按申请的控制器范围离线用 wireless_change_plan 生成方案，传入同一摘要用 wireless_change_show 审阅对象、顺序、回读与逆向命令。缺测导致目标归属不确定时，报告待核实的控制器；缩小范围须由申请明确指定。说明解除封禁后的恢复条件以及踢下线对当前会话的影响。仅在需要人工执行命令时用 wireless_change_apply 交接。有执行回执并要求联机复核时，用 wireless_change_verify 回读。"},
}
