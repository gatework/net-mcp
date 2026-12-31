package server

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/iface"
)

// Identify the subject before interpreting symptoms. A controller session,
// a gateway and an application can all be described as "不通".
var (
	rackDevice      = regexp.MustCompile(`\b(?:[a-z0-9._-]+[-_.])?(?:tor|lf|lef|spn)[-_]?[0-9]+\b|\b(?:fab|dc)[0-9]*[-_.][a-z0-9._-]+\b`)
	changeReference = regexp.MustCompile(`\b[a-f0-9]{64}\b`)
	fabricContext   = regexp.MustCompile(`数据中心|机房|交换网络|交换架构|叶子交换机|脊交换机|交换拓扑|分布式网关|网关一致|虚拟网关|东西向|(?:vlan|vni)[-_ ]?\d+|\b(?:fabric|vxlan|evpn|nve|vtep|spine|leaf|vni|vpc|dcn|anycast|svi|underlay|overlay|nexus)\b|(?:leaf|spine|lef|spn)[-_]?\d+`)
	fabricDevice    = regexp.MustCompile(`\b(?:[a-z0-9][a-z0-9._-]*)?(?:leaf|spine|lf|lef|spn|sw|tor|vtep|n9k|border|bl|rr|core|edge|access|agg|lsw|gw|bdr|asw|csw|dsw)[-_]?(?:\d+[a-z]?|[a-z])\b`)
	fabricEndpoint  = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b|\b(?:[0-9a-f]{2}[:.-]){5}[0-9a-f]{2}\b|\b(?:[0-9a-f]{4}[:.-]){2}[0-9a-f]{4}\b|\b[0-9a-f]{12}\b|\b[0-9a-f]{1,4}:[0-9a-f:]*:[0-9a-f:]*\b`)
)

func (idx *operationIndex) searchFabric(q string, limit int) (searchResult, bool) {
	task, ids := fabricReadIntent(q)
	if len(ids) == 0 {
		return searchResult{}, false
	}
	result := searchResult{Matches: []searchHit{}}
	for _, id := range ids {
		if task == "impact" && len(result.Matches) == 0 && strings.HasPrefix(id, "netops.") {
			continue
		}
		e, ok := idx.byID[id]
		if !ok || e.op.Effect != "read" || len(result.Matches) >= limit {
			continue
		}
		h := e.hit()
		switch id {
		case "fabric.workflow":
			h.Description = "task=" + task + "。" + h.Description
			if task == "impact" {
				h.Description += "先核对维护设备和受影响终端。已知业务两端可再查同范围的跨域路径。策略和监控缺少绑定时保留待核。"
			}
		case "netops.path":
			fields, _ := h.InputSchema["properties"].(map[string]any)
			if fields["policy-snapshot"] != nil && fields["service"] != nil {
				h.Description += "明确两端 IPv4、方向和服务后，可同时指定 policy-snapshot 和 service 核对离线策略。"
			}
		}
		result.Matches = append(result.Matches, h)
	}
	if len(result.Matches) == 0 {
		result.Clarification = "当前目录没有可用的对应查询。请核对授权范围或改用已授权的数据来源。"
	} else if task == "review" {
		if !changeReference.MatchString(q) {
			result.Clarification = "请提供执行回执编号或计划编号，并确认要复核的系统。"
		}
	} else if task != "" {
		if strings.HasPrefix(result.Matches[0].Operation, "netops.") {
			result.Clarification = fabricEndpointQuestion(q, task, nil)
		} else {
			result.Clarification = idx.fabricQuestion(q, task)
		}
	} else if missingContext.MatchString(q) {
		result.Clarification = "请补充要核对的设备或查询范围。"
	}
	return result, true
}

// Decide between overlapping read intents before looking at the visible
// catalog. A missing switch permission must never turn into a Fabric query.
func preferFabricQuery(query, action string, device, port bool) bool {
	q := fabricText(query)
	if q.has("swtele", "园区", "交换遥测", "交换台账") || port || portIntent.MatchString(query) {
		return false
	}
	switch action {
	case "topology", "dependencies", "impact", "redundancy":
	default:
		return false
	}
	// A location ("机房") is explicit scope. A site prefix in a
	// switch name alone does not specify the datacenter workflow.
	if q.has("机房", "叶子交换机", "脊交换机") || !device && rackDevice.MatchString(query) {
		return true
	}
	if device {
		return false
	}
	switch action {
	case "dependencies":
		if q.has("交换机") && q.maintenance() {
			return true
		}
		return q.location() && fabricEndpoint.MatchString(query) && q.has("终端", "服务器", "主机", "虚机", "网卡")
	case "topology":
		return q.has("邻居", "邻接") && q.has("异常", "预期", "不符", "掉线")
	default:
		return q.has("交换机") && !q.has("核心交换机", "堆叠", "聚合", "冗余链路") &&
			(q.maintenance() || q.has("业务", "终端", "主机", "服务", "更换", "电源"))
	}
}

type fabricText string

func (q fabricText) has(words ...string) bool {
	for _, word := range words {
		if strings.Contains(string(q), word) {
			return true
		}
	}
	return false
}

// Mutation, explicit collection and specialist requests keep their normal
// routes. A pre-maintenance risk question is still a read.
func (q fabricText) specialist() bool {
	// “离线检查” describes the evidence source, not a switch outage.
	// Likewise, the 区 in 时区 is not a request for regional health.
	if q.has("基线", "时区", "ntp", "时间源", "授时") && !fabricContext.MatchString(string(q)) {
		return true
	}
	if q.has("执行", "下发", "新增", "删除", "申请", "分配", "回滚", "提交", "预览", "配置基线", "合规", "模板", "采集质量", "证据缺口", "采集批次") {
		return true
	}
	return !explicitlyOffline(string(q)) && q.has("补采", "刷新", "在线采集")
}

func (q fabricText) connectivity() bool {
	return q.has("是否通畅", "通畅吗", "通不畅", "是否互通", "经由", "途经", "经过哪些", "走过",
		"流量路径", "互联异常", "时延高", "会不会通", "网络可达性", "不通", "连不上", "访问不了",
		"连通", "两端", "路径", "走哪", "走向", "到不了", "怎么走", "哪一跳",
		"丢包", "通信失败", "互访", "访问失败", "可达吗", "是否可达", "能通吗", "不互通",
		"互通吗", "超时", "时好时坏", "断在哪", "通信异常", "网络断了", "通不了", "网络中断",
		"访问慢", "时通时断", "不稳定", "无法访问", "无法连接", "访问不", "打不开", "断连",
		"时延", "延迟", "卡在哪", "卡在那", "断点", "通不通", "能不能通", "能否访问",
		"ping", "不达", "不可达")
}

func (q fabricText) location() bool {
	return q.has("接线", "物理接口", "跳线", "网口", "进网", "进来的", "接在哪个", "学到的", "接入位置", "靠哪台", "接在哪儿", "哪个口", "哪个物理", "接口位置", "哪台设备", "交换机端口", "所在交换机", "在哪儿", "接哪儿", "接到哪儿", "接上哪", "上联口", "学到", "网线",
		"接线位置", "在哪个机柜", "机柜", "落到", "挂到", "插的", "哪个交换口", "找端口",
		"归属端口", "接在哪儿", "对应端口", "接入端", "交换机和接口", "交换机和端口", "反查", "接入侧",
		"接入哪个", "哪个接口", "物理口", "所在端口", "学到了", "谁在学", "学在哪", "接到哪",
		"接入交换机", "归属交换机", "接在哪", "终端的位置", "终端位置", "端口归属", "挂靠", "物理端口",
		"接入设备", "接在", "接哪", "接入哪", "哪个口", "哪个端口", "接入口", "定位",
		"在哪", "挂在", "挂哪", "连哪", "接到", "连在", "插在", "落在",
		"学自", "插哪", "端口位置", "接了哪", "接入点", "接入位置", "物理位置", "落点",
		"接入端口", "本地接入", "远端学习", "接的哪", "哪台交换机", "哪个交换机")
}

func (q fabricText) maintenance() bool {
	// 上下线 describes state transitions. Only a separate 下线 denotes
	// taking a switch out of service.
	q = fabricText(strings.ReplaceAll(string(q), "上下线", ""))
	return q.has("下电", "掉电", "断开电源", "维护", "检修", "返修", "送修", "重启", "关机", "断电", "停机", "割接", "升级", "接管", "下线", "停用", "停掉", "替换", "波及", "牵连", "离线", "摘除", "停服", "单归", "双归", "会断", "失联", "失去冗余")
}

func (q fabricText) crossDomain() bool {
	if q.has("fabric", "vxlan") && q.has("交换网和", "和交换网", "交换网与", "与交换网") {
		return true
	}
	return q.has("跨域", "跨模块", "跨来源", "跨系统", "联合定位", "联查", "关联排查", "交换台账", "有线接入", "端到端", "全链路", "swtele", "监控", "策略快照", "防火墙", "安全策略", "firemon", "zabbix", "netdisco", "地址登记", "ipam", "bam", "无线接入")
}

func (q fabricText) businessRoute() (string, []string) {
	query := string(q)
	if !q.has("无线", "防火墙", "基线", "策略", "地址管理", "工单审批", "发布", "回滚", "提交") {
		if q.has("变更", "下发") && q.has("复验", "复测", "验证结果", "回执", "是否成功", "执行成功", "生效", "恢复", "预期", "结果怎么样", "执行结果") {
			if fabricContext.MatchString(query) {
				return "review", []string{"fabric.change.show"}
			}
			return "review", []string{"netops.change.show", "fabric.change.show"}
		}
		if q.has("服务器", "主机", "接线", "双归") && q.has("接入", "接线", "端口", "选口", "双归") && q.has("分配", "接线方案", "接入方案", "接入预览", "推荐", "申请", "新接入", "选口", "规划") && !q.has("下发", "执行", "保存申请", "保存接线") {
			return "", []string{"fabric.assign"}
		}
	}
	return "", nil
}

// Use subject and scope independently of symptoms. An explicit pair of
// hosts traversing a gateway is a path request, while one gateway and its
// address are an infrastructure check.
func fabricReadIntent(query string) (string, []string) {
	query = strings.ToLower(query)
	q := fabricText(query)
	if task, ids := q.businessRoute(); len(ids) > 0 {
		return task, ids
	}
	if q.specialist() {
		return "", nil
	}
	fabric := fabricContext.MatchString(query)
	device := q.has("交换机", "交换设备", "交换节点", "边界设备", "边界节点", "核心设备", "汇聚设备", "网络设备", "这台设备", "一台设备", "路由反射器", "接入节点") || fabricDevice.MatchString(query)
	protocol := q.has("bgp", "ospf", "nve", "vtep", "peer", "对等邻居")
	// Strip recognized addresses before classifying device names. A MAC
	// octet or IPv6 component such as "ac" does not denote a controller.
	endpoints := len(fabricEndpoint.FindAllString(query, 2))
	path := q.pathIntent(endpoints)
	// Other domains retain their dedicated discovery when a user asks
	// specifically about an AP, IPAM, DNS or a firewall rule.
	other := q.has("防火墙", "firemon", "无线", "wifi", "wlan", "zabbix", "netdisco", "ipam", "dns", "dhcp", "地址管理") || wirelessDevice.MatchString(fabricEndpoint.ReplaceAllString(query, " "))
	if other && !fabric && !(path && endpoints == 2 && q.has("路径", "连不上", "不通", "超时", "联查", "排查")) {
		return "", nil
	}
	if endpoints == 2 && path && !q.has("检修", "维护", "重启", "下线") {
		return q.endpointRoute(fabric, path, endpoints)
	}
	if !device && !protocol && endpoints == 0 && q.regionalStatus() {
		return "status", []string{"fabric.workflow", "fabric.patrol"}
	}
	return q.networkRoute(fabric, device, protocol, path, endpoints)
}

func (q fabricText) pathIntent(endpoints int) bool {
	if q.has("流量", "报文") && q.has("经过", "途经", "会过", "要过", "穿过") {
		return true
	}
	if endpoints == 2 && q.has("到", "之间", "发往", "访问", "去", "经过", "方向", "转发", "源", "目的", "通", "中间", "通信", "这条路", "双向") {
		return true
	}
	if endpoints > 0 && q.has("追踪", "链路", "流向", "经过", "另一台", "另一端", "发往", "转发", "通吗", "通信", "互相访问") {
		return true
	}
	return q.connectivity() || q.has("卡住", "跳点", "哪段", "转发链路", "断的", "哪断", "中间经过", "通不起来", "连不通", "哪一段", "转发到", "互相访问", "访问异常", "能访问", "流量经过", "走了哪", "互通", "能不能访问", "哪儿断", "走的路", "哪跳", "通吗")
}

func (q fabricText) regionalStatus() bool {
	if q.crossDomain() || q.has("网关", "邻居", "邻接", "接管", "维护前", "检修前", "设备维护", "基线", "风险对比", "风险明细", "风险规则", "地址池", "容量", "拓扑", "路由表", "变更", "策略", "交换台账", "交换机巡检") {
		return false
	}
	area := q.has("区", "机房", "交换网络", "全网", "整体网络", "整网", "全局网络", "网络", "各区", "全局", "全站", "站点", "整个集群", "整个环境")
	return area && q.health() && !q.location() && !q.connectivity()
}

func (q fabricText) networkRoute(fabric, device, protocol, path bool, endpoints int) (string, []string) {
	impact := q.has("下电", "断电", "检修", "割接", "停机", "单归", "接管", "重启设备", "设备重启") || (device || fabric) && q.has("影响", "中断范围", "替换", "更换", "拔掉", "电源", "会断", "受损")
	if (impact || (fabric || device) && q.maintenance()) && !q.has("变更计划", "变更记录", "变更单") {
		return q.impactRoute()
	}
	if fabric || protocol || device || q.has("网关", "邻接", "邻居", "对等体", "对等端", "路由邻居", "控制面", "svi", "anycast") {
		if task, ids := q.infrastructure(fabric, protocol, path); len(ids) > 0 {
			return task, ids
		}
	}
	return q.endpointRoute(fabric, path, endpoints)
}

func (q fabricText) impactRoute() (string, []string) {
	if q.has("哪些设备", "哪些交换机", "设备清单") {
		return "", []string{"fabric.impact", "fabric.maintenance.assess"}
	}
	if q.has("布线", "连线", "物理拓扑") {
		return "impact", []string{"fabric.impact", "fabric.workflow", "fabric.maintenance.assess"}
	}
	return "impact", []string{"fabric.workflow", "netops.locate", "netops.path", "fabric.maintenance.assess", "fabric.impact"}
}

func (q fabricText) infrastructure(fabric, protocol, path bool) (string, []string) {
	switch {
	case q.has("网关", "anycast", "svi"):
		return "gateway", []string{"fabric.workflow", "fabric.gateway.inspect", "fabric.segment.inspect"}
	case protocol || q.has("邻居", "邻接", "对等端", "对等关系", "对等体", "对端", "会话", "隧道", "建联", "掉邻", "peer", "邻居状态"):
		return "peers", []string{"fabric.workflow", "fabric.peers.inspect", "fabric.bgp.peer", "fabric.ospf.neighbor", "fabric.nve.peer"}
	case !fabric:
		return "", nil
	case q.has("资源池", "地址池", "剩余", "余量", "还剩", "资源容量") && !q.has("mac表", "路由表"):
		return "", []string{"fabric.capacity"}
	case q.has("影响", "受损"):
		return q.impactRoute()
	case q.has("拓扑", "连接图", "物理连接", "接线图", "布线图"):
		return "", []string{"fabric.topology"}
	case q.has("下一跳", "最长前缀", "路由查询", "路由表") && !path:
		return "", []string{"fabric.route.lookup"}
	}
	return "", nil
}

func (q fabricText) health() bool {
	return q.has("体检", "稳吗", "稳不稳", "状态怎样", "状态咋样", "健康", "风险", "警报",
		"告警", "隐患", "问题", "异常", "故障", "整体", "需要留意", "正常吗",
		"情况如何", "总体", "运行得", "优先排查", "巡查", "出事", "有事吗", "概况",
		"优先处理", "状态不对", "出问题", "网络问题", "需要处理", "要处理", "问题清单", "运行得如何",
		"有故障", "是否稳定", "网络现状", "健康度", "值班", "有啥问题", "有问题", "稳定吗",
		"稳不稳定", "运行状况", "运行如何", "概览", "状况如何", "健不健康", "工作情况", "总览",
		"运行情况", "运行状态", "怎么样", "还好吗", "正常", "出了什么问题", "有哪些问题", "状态如何",
		"排障", "排查", "有问题吗")
}

func (q fabricText) endpointRoute(fabric, path bool, endpoints int) (string, []string) {
	asset := endpoints > 0 || q.has("客户端", "网口", "电脑", "网卡", "这台机", "台式机", "工作站", "笔记本", "数据库", "宿主机", "物理机", "网线", "设备地址", "这台设备", "虚机", "虚拟机", "机器", "两个地址", "两边", "流量", "报文", "端点", "源端", "目的端", "终端", "服务器", "主机", "两端", "源地址", "目的地址", "两台", "端到端", "业务", "应用", "ip", "mac")
	cross := q.crossDomain()
	switch {
	case endpoints == 1 && !path && q.has("接入", "端口", "接口", "接线", "进网", "哪里学", "学习到", "物理口") && !q.has("路由表", "下一跳", "错误", "计数器", "crc", "端口状态", "利用率", "告警"):
		if fabric && !cross {
			return "locate", []string{"fabric.workflow", "fabric.endpoint.lookup", "fabric.object.resolve"}
		}
		return "locate", []string{"netops.locate", "fabric.workflow"}
	case path && cross && (asset || fabric):
		return "path", []string{"netops.path", "fabric.workflow"}
	case path && fabric:
		return "path", []string{"fabric.workflow", "fabric.path.trace", "fabric.object.resolve", "netops.path"}
	case path && asset:
		return "path", []string{"netops.path", "fabric.workflow"}
	case q.location() && (cross || !fabric) && (asset || fabric) && !q.has("定位故障", "定位异常", "故障原因"):
		return "locate", []string{"netops.locate", "fabric.workflow"}
	case !fabric || q.has("变更", "配置快照", "复核", "巡检", "风险对比", "风险明细", "风险规则"):
		return "", nil
	case q.location() && !q.has("故障", "原因", "异常"):
		return "locate", []string{"fabric.workflow", "fabric.endpoint.lookup", "fabric.object.resolve"}
	case q.health():
		return "status", []string{"fabric.workflow", "fabric.patrol"}
	}
	return "", nil
}

// Use the projected lookup fields to decide whether to request raw inputs.
// Never repeat identifiers or suggest hidden arguments in a clarification.
func (idx *operationIndex) fabricQuestion(q, task string) string {
	lookup := idx.byID["fabric.object.resolve"]
	fields, _ := lookup.op.InputSchema["properties"].(map[string]any)
	if fields == nil {
		fields = map[string]any{}
	}
	if task == "impact" {
		return impactQuestion(q, fields)
	}
	if task == "locate" || task == "path" {
		return fabricEndpointQuestion(q, task, fields)
	}
	if missingContext.MatchString(q) {
		return "请确认要核对的区域或设备范围。"
	}
	return ""
}

func impactQuestion(q string, fields map[string]any) string {
	seen := map[string]bool{}
	for _, name := range fabricDevice.FindAllString(q, -1) {
		seen[name] = true
	}
	for _, addr := range fabricEndpoint.FindAllString(q, -1) {
		if _, err := netip.ParseAddr(addr); err == nil {
			seen[addr] = true
		}
	}
	if len(seen) > 1 {
		return "识别到多个对象，请确认本次评估哪台设备。多台同时检修不能从单台接管结论推断。"
	}
	if len(seen) == 1 && !missingContext.MatchString(q) {
		if fabricDevice.MatchString(q) && fields["name"] != nil || fabricEndpoint.MatchString(q) && fields["ip"] != nil {
			return ""
		}
	}
	if fields["name"] == nil && fields["ip"] == nil || len(seen) > 0 {
		return "请提供已授权的设备引用 target_id 和对应的 collection_id。"
	}
	if fields["name"] == nil {
		return "请提供要评估的设备管理 IP 或指定批次内的设备引用。"
	}
	return "需要评估哪台设备？请提供设备名或指定批次内的设备引用。"
}

// A nil schema denotes the aggregate path/location operation. It accepts
// addresses, whereas references belong exclusively to a Fabric workflow.
func fabricEndpointQuestion(q, task string, fields map[string]any) string {
	seen := map[string]bool{}
	restricted := fields != nil && fields["ip"] == nil && fields["mac"] == nil
	for _, addr := range fabricEndpoint.FindAllString(q, -1) {
		field := "mac"
		if ip, err := netip.ParseAddr(addr); err == nil {
			field = "ip"
			addr = ip.Unmap().String()
		} else if mac, ok := iface.ParseMAC(addr); ok {
			addr = mac.String()
		} else {
			return "请核对 IP 地址格式。"
		}
		if fields != nil && fields[field] == nil {
			restricted = true
		}
		seen[addr] = true
	}
	if restricted {
		if task == "path" {
			return "请提供同一批次 collection_id 内已授权的起点 source_id 和终点 target_id。"
		}
		return "请提供已授权的终端引用 target_id 和对应的 collection_id。"
	}
	raw, refs := "IP、MAC", ""
	if fields != nil {
		refs = " 或同一批次的对象引用"
		if fields["ip"] == nil {
			raw = "MAC"
		} else if fields["mac"] == nil {
			raw = "IP"
		}
	}
	if task == "path" {
		switch {
		case len(seen) == 0 || missingContext.MatchString(q):
			return "请提供起点和终点的 " + raw + refs + "。"
		case len(seen) == 1:
			return "请补充另一端的地址（对端 " + raw + refs + "），并确认起点和终点。"
		case len(seen) > 2:
			return "发现多个地址，请指定本次查询的起点和终点。"
		}
	} else if len(seen) != 1 || missingContext.MatchString(q) {
		return "要定位哪一个终端？请提供一个 " + raw + refs + "。"
	}
	return ""
}
