package server

import (
	"regexp"
	"strings"
)

const endpointDiagnosis = "netops.diagnose.endpoint"

// A single address plus a connectivity symptom differs from a request to
// look up a MAC or inspect all gateways in one tenant.
var (
	endpointTarget    = regexp.MustCompile(`([0-9]{1,3}\.){3}[0-9]{1,3}|([0-9a-f]{2}[:-]){5}[0-9a-f]{2}|([0-9a-f]{4}[.-]){2}[0-9a-f]{4}|([0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|([0-9a-f]{1,4}:)*[0-9a-f]*::[0-9a-f:]+`)
	endpointRefIntent = regexp.MustCompile(`\brecheck\b|复验引用|原窗复验|原时段复验|原诊断引用`)
	endpointSubject   = regexp.MustCompile(`终端|用户|客户端|接入|客户机|手持机|自助机|设备|工位|工作站|工控机|收银机|打印机|一台|那台|这台|网关不通|笔记本|手机|电脑|主机|endpoint`)
	gatewayIntent     = regexp.MustCompile(`网关|首跳|第一跳|gateway`)
	accessSymptom     = regexp.MustCompile(`不能上网|上不[了去]|断网|掉线|不通|丢包|访问不了|无法访问|无法上网|没网|故障|中断|断连|连不上|断线|上不了网|网络异常|接入异常|排障|事发|不稳定|网络不通|时好时坏`)
	otherIntent       = regexp.MustCompile(`dns|域名|防火墙|firemon|nat转换|策略命中|zabbix|netdisco|路由表|变更|双归|vpc|l2route|分布式网关一致性`)
)

// Give explicit access tasks precedence over generic workflow keywords.
// Two hosts traversing a gateway, or a datacenter gateway under inspection,
// remain path and infrastructure questions respectively.
func accessIncident(q string) bool {
	if portAuthQuery.MatchString(q) && !wirelessAuthQuery.MatchString(q) ||
		endpointRefIntent.MatchString(q) && strings.Contains(q, "终端") {
		return true
	}
	if !gatewayIntent.MatchString(q) {
		return false
	}
	n := len(endpointTarget.FindAllString(q, 2))
	if n > 0 && firstHopOnly.MatchString(q) {
		return true
	}
	if n == 0 && explicitFabric.MatchString(q) && (strings.Contains(q, "批次") || strings.Contains(q, "配置")) {
		return true
	}
	if !endpointIntent(q) || pathIntent.MatchString(q) && (n == 2 && !gatewayPair.MatchString(q) || strings.Contains(q, "端到端")) {
		return false
	}
	return !fabricContext.MatchString(q) || namedBatch.MatchString(q) || accessLeg.MatchString(q)
}

func endpointIntent(q string) bool {
	if otherIntent.MatchString(q) || incidentScope(q) && !gatewayIntent.MatchString(q) {
		return false
	}
	addresses := endpointTarget.FindAllString(q, 2)
	gateway := gatewayIntent.MatchString(q)
	if len(addresses) > 1 && !gateway {
		return false
	}
	if !endpointSubject.MatchString(q) && len(addresses) == 0 {
		return false
	}
	return gateway || accessSymptom.MatchString(q)
}

var (
	locationIntent = regexp.MustCompile(`接在?哪|在哪(个|台|条|儿|里)|位置|定位|最后出现|连在?哪|挂在|接入点在哪`)
	pathIntent     = regexp.MustCompile(`转发路径|两端|哪几跳|沿途|逐跳|经过哪些|路径追踪`)
	explicitDNS    = regexp.MustCompile(`dns|解析记录|域名解析|解析到`)
	explicitFabric = regexp.MustCompile(`fabric|leaf|vtep|分布式网关|anycast|vni`)
	needsTime      = regexp.MustCompile(`事发时段|时间窗|昨[晚天]|今早|前天|凌晨|出事|那几分钟|当时|[0-9]{1,2}[:：][0-9][0-9]`)
	hasZone        = regexp.MustCompile(`时区[为是]?[a-z0-9+-]|北京时间|中国标准时间|上海时间|东八区|utc|gmt|[t ][0-9]{2}:[0-9]{2}(:[0-9]{2})?(z|[+-][0-9]{2}:[0-9]{2})`)
	missingScope   = regexp.MustCompile(`(重叠|重了|重复|同一个地址|两个|多个|不确定|不清楚|忘了).*(vrf|区域|站点|租户|园区)|(vrf|区域|站点|租户).*(重叠|不清楚|不确定|忘了|分不清|不知道)`)
	missingBatch   = regexp.MustCompile(`(原来|之前|那|上个班|指定|固定|锁定|按).{0,8}((wireless|baseline|swtele|fabric) *)?(批次|两批|原批|那批|一批)|回放|重放|还原.*批次`)
	namedBatch     = regexp.MustCompile(`(wireless|baseline|swtele|fabric)\s*=[a-z0-9]|批次\s*[a-z0-9_-]+|[a-z][a-z0-9_.-]*[-0-9][a-z0-9_.-]*\s*批次`)
	missingService = regexp.MustCompile(`(端口|协议|服务).{0,6}(没|未|未知|不清楚|不知道|不确定|漏填|漏写|待补)|(没|未|缺少|不清楚|不知道).{0,7}(协议|端口)`)
)

// Score only visible operations. A request for an explicit source or a pair
// of endpoints takes precedence over incidental mentions of a symptom.
func (idx *operationIndex) routeIncident(q string, scores map[string]float64, domains map[string]bool) {
	var id string
	n := len(endpointTarget.FindAllString(q, 2))
	switch {
	case domains["assurance"] || domains["netdisco"] || domains["zabbix"]:
		return
	case endpointRefIntent.MatchString(q) && (n == 1 || strings.Contains(q, "终端")) && !otherIntent.MatchString(q):
		id = endpointDiagnosis
	case reviewIntent(q) && !gatewayIntent.MatchString(q):
		return
	case n > 0 && strings.Contains(q, "漫游") && !gatewayIntent.MatchString(q):
		id = "wireless.roam"
	case n == 0 && portAuthQuery.MatchString(q) && !wirelessAuthQuery.MatchString(q):
		id = "netops.access.check"
	case n > 0 && gatewayIntent.MatchString(q) && firstHopOnly.MatchString(q):
		id = endpointDiagnosis
	case explicitDNS.MatchString(q) && strings.Contains(q, "区域") && !mutatingIntent.MatchString(q) && !dnsName.MatchString(q):
		id = "bam.dns.zone.list"
	case explicitDNS.MatchString(q) && dnsRecordQuery.MatchString(q) && !mutatingIntent.MatchString(q):
		id = "bam.dns.lookup"
	case gatewayIntent.MatchString(q) && explicitFabric.MatchString(q) && n == 0 && !accessSymptom.MatchString(q):
		id = "fabric.gateway.inspect"
	case n > 0 && strings.Contains(q, "关联") && strings.Contains(q, "ap") && !gatewayIntent.MatchString(q):
		id = "wireless.client.associations"
	case !gatewayIntent.MatchString(q) && strings.Contains(q, "认证") && (strings.Contains(q, "基线") || strings.Contains(q, "nac")) && n > 0:
		id = "netops.diagnose"
	case n >= 1 && pathIntent.MatchString(q) && !otherIntent.MatchString(q) && (n == 2 && !gatewayPair.MatchString(q) || strings.Contains(q, "服务器") || strings.Contains(q, "端到端")):
		id = "netops.path"
	case locationIntent.MatchString(q) && !otherIntent.MatchString(q) && !explicitFabric.MatchString(q) && !gatewayIntent.MatchString(q) && (n == 1 || strings.Contains(q, "mac")) && (!accessSymptom.MatchString(q) || strings.Contains(q, "不用排障") || strings.Contains(q, "位置证据")):
		id = "netops.locate"
	case endpointIntent(q):
		id = endpointDiagnosis
	default:
		// Generic location words in an operation schema are not a task match.
		if _, ok := scores[endpointDiagnosis]; ok {
			scores[endpointDiagnosis] *= 0.2
		}
		return
	}
	if _, ok := idx.byID[id]; !ok {
		// 802.1X is also indexed under wireless. With a wired port explicitly
		// requested, an AP listing is not a substitute for a hidden join.
		if id == "netops.access.check" && wiredPort.MatchString(q) {
			clear(scores)
		}
		return
	}
	module, _, _ := strings.Cut(id, ".")
	domains[module] = true
	scores[id] += 250
}

func endpointQuestion(q string) string {
	var fields []string
	n := len(endpointTarget.FindAllString(q, 2))
	if n == 0 || n == 1 && gatewayPair.MatchString(q) {
		fields = append(fields, "故障终端的 IP 或 MAC")
	}
	if endpointRefIntent.MatchString(q) {
		if !strings.Contains(q, "ep1.") {
			fields = append(fields, "原诊断 next_actions 中的完整 recheck 引用")
		}
		if len(fields) > 0 {
			return "请补充" + strings.Join(fields, "、") + "。"
		}
		return ""
	}
	if !namedBatch.MatchString(q) && (needsTime.MatchString(endpointTarget.ReplaceAllString(q, "")) && !hasZone.MatchString(q) || missingBound.MatchString(q)) {
		fields = append(fields, "事发起止时间和时区")
	}
	if missingScope.MatchString(q) && !namedScope.MatchString(q) {
		fields = append(fields, "唯一的站点、区域或 VRF")
	}
	if missingBatch.MatchString(q) && !namedBatch.MatchString(q) {
		fields = append(fields, "各来源模块和原始采集批次 ID")
	}
	if n < 2 && strings.Contains(q, "指定") && gatewayIntent.MatchString(q) && !strings.Contains(q, "批次") {
		fields = append(fields, "指定的网关 IP")
	}
	if len(fields) > 0 {
		return "请补充" + strings.Join(fields, "、") + "。"
	}
	return ""
}

func incidentQuestion(q, id string) string {
	switch id {
	case endpointDiagnosis:
		return endpointQuestion(q)
	case "fabric.gateway.inspect":
		if strings.Contains(q, "批次") && !namedBatch.MatchString(q) {
			return "请提供要复核的 Fabric 采集批次 ID。"
		}
	case "netops.path":
		if len(endpointTarget.FindAllString(q, 2)) == 1 && pathIntent.MatchString(q) {
			return "请补充目的端的 IP 或 MAC 地址。"
		}
	case "firemon.search":
		if missingService.MatchString(q) {
			return "请补充协议和服务端口。"
		}
	}
	return ""
}

var (
	dnsName        = regexp.MustCompile(`[a-z0-9-]+[.][a-z]{2,}`)
	dnsRecordQuery = regexp.MustCompile(`视图|地址|记录|解析到|[a-z0-9-]+[.][a-z]{2,}`)
	mutatingIntent = regexp.MustCompile(`变更|创建|新增|删除|更新|修改|部署|回滚|写入|批量`)
	gatewayPair    = regexp.MustCompile(`(网关|gateway)(地址|ip|为|是|设为)?[ :=：]*([0-9]+[.]|[0-9a-f]+:)|([0-9]+[.]){3}[0-9]+[ ]*(这[个台](默认)?|是(默认)?)网关`)
	namedScope     = regexp.MustCompile(`(vrf|site|region|站点|园区)[ =：:]+[a-z0-9_-]+`)
)

var (
	wirelessAuthQuery = regexp.MustCompile(`无线|漫游|wifi|wlan|ssid|接入点`)
	wiredPort         = regexp.MustCompile(`有线|交换机|物理|ethernet|接入口`)
	portAuthQuery     = regexp.MustCompile(`(物理|接口|端口|接入口).*(认证|802[.]1x|授权会话)|(认证|802[.]1x).*(接口|物理口|端口)`)
	accessLeg         = regexp.MustCompile(`第一跳|首跳|(?:终端|接入|客户端|电脑).{0,12}到(?:默认)?网关`)
	firstHopOnly      = regexp.MustCompile(`(先|只|优先).{0,8}(第一跳|首跳|终端到网关)`)
	missingBound      = regexp.MustCompile(`(结束|开始|截止|起始)(时间|时刻)?.{0,6}(没|未|待|缺|不清楚|忘了)|(只有|只截到|仅知|只记得).{0,3}(开始|结束|起始)时间`)
)
