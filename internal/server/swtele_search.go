package server

import (
	"regexp"
	"strings"
)

const switchReview = "swtele.review"

var (
	switchRecovery    = regexp.MustCompile(`\breview\b|复盘|业务恢复|恢复验证|业务验证|恢复证据|(值班|故障|整改|交接)复核|交接步骤|是否恢复|恢复了吗|已恢复吗`)
	switchPatrol      = regexp.MustCompile(`\bpatrol\b|交接班|日常巡检|例行巡检|每日巡检|巡检总览`)
	switchContext     = regexp.MustCompile(`swtele|交换(机|网|侧|拓扑|遥测|台账)|园区网|接入层|聚合口|聚合组|聚合链路|聚合成员|堆叠|上联口|下联口|物理端口|园区链路|lldp|cdp|lacp|irf|eth-trunk|bridge-aggregation`)
	switchDevice      = regexp.MustCompile(`\b[a-z0-9_-]*(sw|core|dist|access|edge)[-_a-z]*[0-9]+[a-z0-9_-]*\b|设备(名|键|编号|id)?[ =：:]+[a-z0-9_-]+`)
	physicalPort      = regexp.MustCompile(`(x?ge|gi|te|eth|ethernet|gigabitethernet|xe-?)\s*[0-9]+(/[0-9]+)+`)
	switchGroup       = regexp.MustCompile(`(eth-trunk|bridge-aggregation|port-channel|po|bag[g]?)\s*[0-9]+`)
	switchPort        = regexp.MustCompile(physicalPort.String() + "|" + switchGroup.String())
	oneMember         = regexp.MustCompile(`(拔|断|停|移除|摘|检修|维护)(掉|开|下|出|用)?(其中)?(一|1)(根|条|路|个(成员|物理口))|each-member`)
	individualMember  = regexp.MustCompile(`逐根|单根|逐成员|(逐个|分别|单独|单[个条]?|每个?|一[个条根]|任意?一).{0,5}成员|成员.{0,3}(逐个|分别|单独)`)
	memberExit        = regexp.MustCompile(`断开|退出|移除|停用|推演|模拟|假设|如果|会怎样|会怎么样`)
	deviceExit        = regexp.MustCompile(`整(台|机)|全机|断电|下电|关机|停机`)
	otherNetwork      = regexp.MustCompile(`数据中心|机房布线|布线|spine|evpn|vxlan|vpc|无线|防火墙|基线|认证|准入|控制器|zabbix|netdisco|assurance|联合诊断|联合观测|ifindex|跨域|历史巡检|批次列表|上下线|反复掉线|实测管理状态|接线图|租户|802[.]1x|有线无线|跨模块`)
	maintenanceIntent = regexp.MustCompile(`检修|维护|割接|停机|断电|下线|下电|重启前|拔掉|拔一|拔出|拔线|关停|停掉|停用|摘掉|关机|整组退出|整机退出|端口退出|单口退出|maintenance|准备停|能不能停|能否停`)
	impactIntent      = regexp.MustCompile(`影响|波及|受损|中断范围|停哪些|impact`)
	redundancyIntent  = regexp.MustCompile(`冗余|备链路|单点|单链路|单归|双归|还剩|剩余(链路|容量|带宽)|活动成员|冗备`)
	dependencyIntent  = regexp.MustCompile(`依赖|上游|下游|下联(有|是|连|设备)|上联(到|是|连|设备)|连到哪|接到哪`)
	previewIntent     = regexp.MustCompile(`(预览|先看|看看|试算).*(补采|采集|刷新)|(补采|采集|刷新).*(预览|范围|预估)`)
	portIntent        = regexp.MustCompile(`端口|接口|单口|上联口|下联口|成员口|聚合口|聚合组|聚合链路|这根线|这条链路`)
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
	member, maintenance := switchWithdrawal(q)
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
	switch question := switchScopeQuestion(q); {
	case question != "":
		result.Clarification = question
	case action == "collect.preview" && !device && !endpointTarget.MatchString(q) && !namedScope.MatchString(q):
		result.Clarification = "请提供要预览的设备或已选范围。"
	case action == "triage" || action == "topology" || action == "situation" || action == "collect.preview" || action == "review":
		return result, true
	case action == "diagnose" && !device && !endpointTarget.MatchString(q):
		result.Clarification = "请提供终端 IP、MAC 或交换机和端口。"
	case !device && !endpointTarget.MatchString(q):
		result.Clarification = "请提供交换机名称、设备 ID 或管理地址。"
	case result.Clarification == "" && (action == "impact" || action == "port") && !port && portIntent.MatchString(q):
		result.Clarification = "请确认具体端口名，区分聚合口和成员口。"
	}
	return result, true
}

func switchScopeQuestion(q string) string {
	if missingScope.MatchString(q) && !namedScope.MatchString(q) {
		return "请确认唯一的站点或设备标识。"
	}
	if missingBatch.MatchString(q) && !namedBatch.MatchString(q) {
		return "请提供需要回放的交换台账批次。"
	}
	return ""
}

func switchWithdrawal(q string) (member, maintenance bool) {
	maintenance = maintenanceIntent.MatchString(q)
	member = oneMember.MatchString(q) || individualMember.MatchString(q) && (maintenance || memberExit.MatchString(q))
	return member, maintenance || member
}

// One simulation removes one object. A named physical member takes
// precedence over its group, but never combine multiple withdrawals.
func switchMaintenanceHint(q string, member, eachMember bool) (hint, question string) {
	switch {
	case multipleNames(switchDevice, switchPort.ReplaceAllString(q, " ")):
		return "maintenance=true 每次只推演一台设备上的对象。", "请先选择一台交换机，单独推演不能证明同时退出的影响。"
	case multipleNames(physicalPort, q) || multipleNames(switchGroup, q):
		return "maintenance=true 每次只推演一个物理口或聚合组。", "请先选择一个端口或聚合组，逐个推演不能证明同时退出的影响。"
	case deviceExit.MatchString(q) && switchPort.MatchString(q):
		return "整机检修传 maintenance=true 并省略 port。", "请确认退出的是整台设备还是指定端口。"
	case deviceExit.MatchString(q):
		return "整机检修传 maintenance=true 并省略 port。", ""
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

func multipleNames(re *regexp.Regexp, q string) bool {
	var first string
	for _, name := range re.FindAllString(q, -1) {
		if first != "" && first != name {
			return true
		}
		first = name
	}
	return false
}

func switchAction(q string, maintenance, port bool) string {
	switch {
	case previewIntent.MatchString(q):
		return "collect.preview"
	case requestedOnline(q) && !explicitlyOffline(q):
		return ""
	case switchRecovery.MatchString(q) && (!strings.Contains(q, "风险") || strings.Contains(q, "业务")):
		return "review"
	case !maintenance && !impactIntent.MatchString(q) && port && switchPortSymptom(q):
		return "diagnose"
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

// Specific symptoms on one named port are a diagnosis. Counter reports,
// explicit paths and endpoint pairs have their own operations.
func switchPortSymptom(q string) bool {
	has := taskWords(q)
	return (accessSymptom.MatchString(q) || has("排查", "诊断")) &&
		!has("排行", "排名", "统计", "计数", "增量", "增长", "次数", "丢包率", "路径", "网关", "crc", "错包", "光功率", "频繁") &&
		len(endpointTarget.FindAllString(q, 2)) < 2
}

// A single-provider request must stay within the switch ledger. A reference
// such as swtele=s1 in a multi-source incident is not a provider directive.
func switchEvidenceRead(q string, scoped bool) string {
	has := taskWords(q)
	if !scoped && (!has("swtele", "交换台账", "交换遥测", "交换侧") || namedBatch.MatchString(q)) {
		return ""
	}
	if explicitFabric.MatchString(q) || otherNetwork.MatchString(q) || mutatingIntent.MatchString(q) ||
		requestedOnline(q) && !explicitlyOffline(q) || maintenanceIntent.MatchString(q) || impactIntent.MatchString(q) ||
		has("跨系统", "多来源", "联合", "联查", "端到端", "批次列表", "复验引用", "计数", "排行", "排名", "统计", "丢包率") {
		return ""
	}
	switch len(fabricEndpoint.FindAllString(q, 3)) {
	case 1:
		switch {
		case accessSymptom.MatchString(q) || has("排查", "诊断"):
			return "swtele.diagnose"
		case locationIntent.MatchString(q) || has("接入口", "接入端口", "哪个端口"):
			return "swtele.locate"
		}
	case 2:
		if has("路径", "访问", "互通", "连通", "不通", "哪几跳") {
			return "swtele.path"
		}
	}
	return ""
}
