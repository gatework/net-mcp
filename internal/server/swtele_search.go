package server

import (
	"regexp"
	"strings"
)

const switchReview = "swtele.review"

var (
	endpointTarget    = regexp.MustCompile(`([0-9]{1,3}\.){3}[0-9]{1,3}|([0-9a-f]{2}[:-]){5}[0-9a-f]{2}|([0-9a-f]{4}[.-]){2}[0-9a-f]{4}|([0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|([0-9a-f]{1,4}:)*[0-9a-f]*::[0-9a-f:]+`)
	gatewayIntent     = regexp.MustCompile(`网关|首跳|第一跳|gateway`)
	accessSymptom     = regexp.MustCompile(`不能上网|上不[了去]|断网|掉线|不通|丢包|访问不了|无法访问|无法上网|没网|故障|中断|断连|连不上|断线|上不了网|网络异常|接入异常|排障|事发|不稳定|网络不通|时好时坏`)
	explicitFabric    = regexp.MustCompile(`fabric|leaf|vtep|分布式网关|anycast|vni`)
	missingScope      = regexp.MustCompile(`(重叠|重了|重复|同一个地址|两个|多个|不确定|不清楚|忘了).*(vrf|区域|站点|租户|园区)|(vrf|区域|站点|租户).*(重叠|不清楚|不确定|忘了|分不清|不知道)`)
	missingBatch      = regexp.MustCompile(`(原来|之前|那|上个班|指定|固定|锁定|按).{0,8}((wireless|baseline|swtele|fabric) *)?(批次|两批|原批|那批|一批)|回放|重放|还原.*批次`)
	namedBatch        = regexp.MustCompile(`(wireless|baseline|swtele|fabric)\s*=[a-z0-9]|批次\s*[a-z0-9_-]+|[a-z][a-z0-9_.-]*[-0-9][a-z0-9_.-]*\s*批次`)
	mutatingIntent    = regexp.MustCompile(`变更|创建|新增|删除|更新|修改|部署|回滚|写入|批量`)
	namedScope        = regexp.MustCompile(`(vrf|site|region|站点|园区)[ =：:]+[a-z0-9_-]+`)
	switchRecovery    = regexp.MustCompile(`\breview\b|复盘|业务恢复|恢复验证|业务验证|恢复证据|(值班|故障|整改|交接)复核|交接步骤|是否恢复|恢复了吗|已恢复吗`)
	switchPatrol      = regexp.MustCompile(`\bpatrol\b|交接班|日常巡检|例行巡检|每日巡检|巡检总览`)
	switchContext     = regexp.MustCompile(`swtele|交换(机|网|侧|拓扑|遥测|台账)|园区网|接入层|聚合口|聚合链路|聚合成员|堆叠|上联口|下联口|物理端口|园区链路|lldp|cdp|lacp|irf|eth-trunk|bridge-aggregation`)
	switchDevice      = regexp.MustCompile(`\b[a-z0-9_-]*(sw|core|dist|access|edge)[-_a-z]*[0-9]+[a-z0-9_-]*\b|设备(名|键|编号|id)?[ =：:]+[a-z0-9_-]+`)
	physicalPort      = regexp.MustCompile(`(x?ge|gi|te|eth|ethernet|gigabitethernet|xe-?)\s*[0-9]+(/[0-9]+)+`)
	switchGroup       = regexp.MustCompile(`(eth-trunk|bridge-aggregation|port-channel|po|bag[g]?)\s*[0-9]+`)
	switchPort        = regexp.MustCompile(physicalPort.String() + "|" + switchGroup.String())
	oneMember         = regexp.MustCompile(`(拔|断|停|移除|摘|检修|维护)(掉|开|下)?(其中)?(一|1)(根|条|个|路)|逐根|逐个成员|单根|单条成员|each-member`)
	otherNetwork      = regexp.MustCompile(`数据中心|机房布线|布线|spine|evpn|vxlan|vpc|无线|防火墙|基线|认证|准入|控制器|zabbix|netdisco|assurance|联合诊断|联合观测|ifindex|跨域|历史巡检|批次列表|上下线|反复掉线|实测管理状态|接线图|租户|802[.]1x|有线无线|跨模块`)
	maintenanceIntent = regexp.MustCompile(`检修|维护|割接|停机|断电|下线|下电|重启前|拔掉|拔一|拔出|拔线|关停|停掉|摘掉|maintenance|准备停|能不能停|能否停`)
	impactIntent      = regexp.MustCompile(`影响|波及|受损|中断范围|停哪些|impact`)
	redundancyIntent  = regexp.MustCompile(`冗余|单点|单链路|单归|双归|还剩|剩余(链路|容量|带宽)|活动成员|冗备`)
	dependencyIntent  = regexp.MustCompile(`依赖|上游|下游|下联(有|是|连|设备)|上联(到|是|连|设备)|连到哪|接到哪`)
	previewIntent     = regexp.MustCompile(`(预览|先看|看看|试算).*(补采|采集|刷新)|(补采|采集|刷新).*(预览|范围|预估)`)
	portIntent        = regexp.MustCompile(`端口|接口|上联口|下联口|成员口|聚合口|这根线|这条链路`)
)

// Route only an unambiguous switch question. Never guess an operation from
// another module when the corresponding native read is absent from this view.
func (idx *operationIndex) routeSwitch(q string) (searchResult, bool) {
	result := searchResult{Matches: []searchHit{}}
	port := switchPort.MatchString(q)
	device := switchDevice.MatchString(switchPort.ReplaceAllString(q, " "))
	if switchPatrol.MatchString(q) {
		return result, false
	}
	if strings.Contains(q, "清单") && !(maintenanceIntent.MatchString(q) && switchContext.MatchString(q)) {
		return result, false
	}
	if explicitFabric.MatchString(q) || otherNetwork.MatchString(q) || mutatingIntent.MatchString(q) {
		return result, false
	}
	if !device && !port && !switchContext.MatchString(q) {
		return result, false
	}
	member := oneMember.MatchString(q)
	maintenance := maintenanceIntent.MatchString(q) || member
	action := switchAction(q, maintenance, port)
	if action == "" || preferFabricQuery(q, action, device, port) {
		return result, false
	}
	entry, ok := idx.byID["swtele."+action]
	if !ok || entry.op.Effect != "read" {
		return result, true
	}
	hit := entry.hit()
	if action == "impact" && maintenance {
		properties, _ := hit.InputSchema["properties"].(map[string]any)
		if properties["maintenance"] == nil {
			return result, true
		}
		hint, question := switchMaintenanceHint(q, member, properties["each-member"] != nil)
		result.Clarification = question
		hit.Description = hint + hit.Description
	}
	result.Matches = append(result.Matches, hit)
	switch {
	case missingScope.MatchString(q) && !namedScope.MatchString(q):
		result.Clarification = "请确认唯一的站点或设备标识。"
	case missingBatch.MatchString(q) && !namedBatch.MatchString(q):
		result.Clarification = "请提供需要回放的交换台账批次。"
	case action == "collect.preview" && !device && !endpointTarget.MatchString(q) && !namedScope.MatchString(q):
		result.Clarification = "请提供要预览的设备或已选范围。"
	case action == "triage" || action == "topology" || action == "situation" || action == "collect.preview" || action == "review":
		return result, true
	case action == "diagnose" && !device && !endpointTarget.MatchString(q):
		result.Clarification = "请提供终端 IP、MAC 或交换机和端口。"
	case !device && !endpointTarget.MatchString(q):
		result.Clarification = "请提供交换机名称、设备 ID 或管理地址。"
	case (action == "impact" || action == "port") && !port && portIntent.MatchString(q):
		result.Clarification = "请确认具体端口名，区分聚合口和成员口。"
	}
	return result, true
}

func switchMaintenanceHint(q string, member, eachMember bool) (hint, question string) {
	switch {
	case physicalPort.MatchString(q):
		return "传 maintenance=true，port 只填指定的物理成员口。", ""
	case member && switchGroup.MatchString(q) && eachMember:
		return "传 maintenance=true 和 each-member=true，port 填聚合组，逐根推演并列出差异。", ""
	case member:
		return "确定物理成员口后再传 maintenance=true 和 port。", "请提供具体物理成员口，避免误将整组移除。"
	case switchGroup.MatchString(q):
		return "传 maintenance=true，port 填聚合组，评估整组退出。", ""
	default:
		return "检修前传 maintenance=true，按目标设备和可选端口只读评估。", ""
	}
}

func switchAction(q string, maintenance, port bool) string {
	switch {
	case previewIntent.MatchString(q):
		return "collect.preview"
	case requestedOnline(q) && !explicitlyOffline(q):
		return ""
	case switchRecovery.MatchString(q) && (!strings.Contains(q, "风险") || strings.Contains(q, "业务")):
		return "review"
	case !maintenance && endpointTarget.MatchString(q) && (gatewayIntent.MatchString(q) || accessSymptom.MatchString(q)):
		return ""
	case maintenance || impactIntent.MatchString(q):
		return "impact"
	case redundancyIntent.MatchString(q):
		return "redundancy"
	case dependencyIntent.MatchString(q):
		return "dependencies"
	case strings.Contains(q, "拓扑") || strings.Contains(q, "邻居"):
		return "topology"
	case strings.Contains(q, "态势") || strings.Contains(q, "站点劣化"):
		return "situation"
	case strings.Contains(q, "值班交接"):
		return "triage"
	case strings.Contains(q, "终端丢包") && !gatewayIntent.MatchString(q) && !strings.Contains(q, "路径"):
		return "diagnose"
	case strings.Contains(q, "漂移"):
		return "drift"
	case strings.Contains(q, "配置意图") || strings.Contains(q, "允许哪些vlan"):
		return "intent"
	case (port || portIntent.MatchString(q)) && (strings.Contains(q, "状态") || strings.Contains(q, "接了什么")):
		return "port"
	default:
		return ""
	}
}
