package server

import (
	"cmp"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/gatework/netops/v2/operator"
)

// These labels expand operator vocabulary for ranking. Catalog membership,
// effects, fields and executable routes always come from the projected entries.
var domainTerms = map[string]string{
	"zabbix":    "Zabbix 主机 监控项 触发器 告警 速率",
	"assurance": "Netdisco Zabbix 联合诊断 端口绑定 交叉核对",
	"netdisco":  "Netdisco 设备发现 交换机端口 MAC 观测",
	"bam":       "地址管理 地址登记 地址分配 IPAM BlueCat BAM DHCP DNS",
	"baseline":  "基线 合规 检查项 安全基线 巡检规则 加固",
	"fabric":    "交换网络 接线 布线 机架 资源分配 维护影响",
	"firemon":   "防火墙 访问控制 安全策略 放行 拒绝 策略命中 工单 NAT",
	"netops":    "跨模块 跨来源 历史观测 环境清单 联合定位",
	"swtele":    "交换遥测 台账 批次 接入交换机 转发 路由 端口统计",
	"wireless":  "无线 WLAN WiFi 控制器 射频 漫游 SSID",
}

// Domain names in an operator's question disambiguate common terms such as
// snapshot, coverage and interface without changing the searchable scope.
var domainNames = map[string][]string{
	"zabbix":    {"zabbix", "监控项", "触发器"},
	"assurance": {"assurance", "联合诊断", "端口绑定"},
	"netdisco":  {"netdisco", "网络发现"},
	"bam":       {"bam", "bluecat", "ipam", "地址管理", "dns", "dhcp"},
	"baseline":  {"baseline", "基线", "合规", "加固", "检查项"},
	"fabric":    {"fabric", "布线", "接线", "数据中心", "交换拓扑", "vni资源"},
	"firemon":   {"firemon", "防火墙", "防火墙策略", "nat转换"},
	"netops":    {"netops", "综合巡检", "跨域", "跨模块", "跨来源", "跨系统", "资产登记"},
	"swtele":    {"swtele", "交换遥测", "交换台账", "台账", "光模块", "光功率", "收光", "上下线", "端口抖动"},
	"wireless":  {"wireless", "无线", "wlan", "wifi", "接入点", "射频", "漫游", "802.1x"},
}

var actionTerms = map[string]string{
	"collections":   "查采集批次 列表 历史批次 固定批次 分页",
	"members":       "批次成员 设备键 采集失败 观测数量",
	"reproject":     "离线重建 重新解析 观测投影 固定批次",
	"model":         "结构化 领域建模 批次模型 离线 观测表",
	"refresh":       "刷新 只读补采 新批次",
	"snapshot.list": "配置快照 已导入快照 快照列表 快照清单 最近一次",
	"snapshot.show": "快照详情 快照成员 观测时间",
	"capacity":      "容量 剩余资源 剩余多少 利用率 用满",
	"topology":      "拓扑 物理连接 连接关系",
	"flap":          "端口抖动 端口反复 上下线 接口上下线 频繁掉线 链路抖动 反复断开 闪断",
	"optics":        "收发功率 接收功率 光模块异常 光功率 收光功率 发光功率 光衰",
	"summary":       "数量 分布 总览 总数 概况",
	"nat":           "地址转换 NAT映射 转换关系",
	"usage":         "对象使用 使用情况 未使用 长期闲置",
	"coverage":      "巡检覆盖 覆盖多少设备 缺少证据",
	"report":        "巡检报告 偏离报告 检查报告",
	"dns.zone.list": "DNS区域 区域列表 DNS视图 权威区域",
}

var taskTerms = map[string]string{
	"fabric.topology":             "机房布线 接线图 设备互联 怎么连",
	"swtele.capacity":             "端口容量 接口容量 端口余量 空口",
	"fabric.reference.list":       "审核版本 历史依据 基线版本 意图版本",
	"fabric.baseline.evaluate":    "设备基线 固定批次 检查 配置合规",
	"fabric.baseline.explain":     "配置基线 偏离 依据 期望",
	"fabric.intent.drift":         "意图偏离 预期 配置漂移",
	"fabric.region.evaluate":      "区域规则 一致性检查 跨设备核对",
	"fabric.capacity.inspect":     "容量 资源 利用率 MAC表",
	"fabric.bgp.peer":             "EVPN BGP 对等体 邻居 会话 前缀",
	"fabric.ospf.neighbor":        "OSPF 邻居 邻接 Underlay",
	"fabric.interface.inspect":    "接口 端口 物理口 运行",
	"fabric.portchannel.inspect":  "聚合链路 成员 捆绑 port-channel",
	"fabric.path.trace":           "固定批次 路径分析 端点 连通性 逐跳",
	"fabric.maintenance.assess":   "固定批次 维护接管 备链路 影响分析",
	"fabric.risk.explain":         "单项风险 解释 规则 原因 证据",
	"fabric.risk.recheck":         "单项风险 复核 恢复",
	"fabric.collection.quality":   "采集质量 超时 中断 采样跨度",
	"fabric.retry.review":         "补采 复核 命令恢复",
	"fabric.evidence.gaps":        "证据缺口 缺失维度 缺证",
	"fabric.refresh.one":          "单台设备 定向补采 单机刷新",
	fabricCompliance:              "Fabric 关联 独立基线 已归档 合规",
	"fabric.object.resolve":       "固定批次 解析对象 作用域 歧义",
	"fabric.fact.list":            "观测事实 属性 事实清单",
	"fabric.relation.list":        "对象关系 归属 邻接 关联",
	"fabric.evidence.explain":     "证据溯源 证据时间 核实来源",
	"fabric.endpoint.lookup":      "L2Route IP MAC 定位 终端 远端学习 接入点 vPC",
	"fabric.peers.inspect":        "邻居 Underlay Overlay OSPF EVPN NVE 对端",
	"fabric.gateway.inspect":      "分布式网关 anycast SVI VNI 一致性 漏配",
	"netops.patrol":               "交接班 巡检 今日变化 优先级 全局总览 影响范围 日报",
	"fabric.patrol":               "VXLAN 日常巡检 新增恶化 证据中断 变化",
	"baseline.patrol":             "基线 合规 整改变化 日常巡检",
	"swtele.patrol":               "交换机 端口劣化 日常巡检",
	"wireless.patrol":             "无线 AP 接入 服务 日常巡检 无线接班 值班交接 待核实",
	"bam.patrol":                  "DNS 关注清单 预期 视图 日常巡检",
	"firemon.patrol":              "关键流 关注清单 日常巡检",
	"fabric.route.receipts":       "IPv4 路由表 点查回执 已有批次 路由发现",
	"fabric.route.lookup":         "IPv4 路由 最佳前缀 下一跳 ECMP",
	"fabric.endpoint.attachments": "接入口 双归属 端点学习 终端接入",
	"fabric.segment.inspect":      "网段检查 VNI 映射 网关 SVI",
	"fabric.vpc.inspect":          "双归属 vPC 一致性 对端 聚合成员",
	"fabric.evpn.route":           "EVPN 路由 下一跳",
	"fabric.nve.peer":             "隧道对端 NVE VTEP",
	"fabric.risk.evaluate":        "风险评估 规则判定 通过 未知",
	"fabric.risk.list":            "风险清单 风险列表",
	"fabric.risk.compare":         "风险对比 恢复 评估差异",
	"fabric.diagnose":             "VXLAN 诊断 故障 证据缺口 最小补采",
	"fabric.change.preview":       "预览变更 变更影响 网关增量",

	"assurance.port.observe":          "联合诊断 端口状态 交换机 监控告警 一致性",
	"assurance.endpoint.locate":       "联合定位 终端接入 IP MAC 接在哪 端口告警",
	"assurance.port.traffic":          "端口流量 带宽 收发 峰值",
	"assurance.compare":               "比对两个批次 历史差异",
	"assurance.binding.check":         "核验绑定 接口索引 ifIndex",
	"zabbix.traffic":                  "监控流量 峰值 带宽 速率曲线",
	"zabbix.problem.list":             "未恢复告警 未解决问题 活跃告警",
	"zabbix.event.list":               "历史事件 告警记录",
	"netdisco.node.locate":            "终端定位 接入口 终端位置 接在哪 IP MAC 地址 交换机",
	"netdisco.device.search":          "按厂商 型号 名称 搜索 查设备 查资产",
	"netdisco.device.get":             "最近发现时间 数据新鲜度 设备详情 MAC 采集 ARP 采集",
	"netdisco.port.get":               "端口 接口 状态 双工 速率 VLAN 成员 PVID",
	"netdisco.port.nodes":             "列出端口活跃终端 查看全部 MAC 列表",
	"netdisco.port.issues":            "接口异常 错误禁用 errdisable STP 阻塞 VLAN 不一致 双工不匹配",
	"netdisco.change.prepare":         "重新发现 单设备发现 准备发现作业",
	"netdisco.change.verify":          "核对发现作业 查看发现结果 队列",
	"bam.ip":                          "地址归属 地址登记 地址分配 分给了谁 分配记录 地址管理 占用 IP MAC",
	"bam.dns.lookup":                  "域名解析 正向解析 反向解析 视图 域名",
	"baseline.capabilities":           "基线整改支持能力 权限边界 设备型号 支持写入",
	"baseline.change.plan":            "基线整改设计 整改计划 修复计划",
	"baseline.change.show":            "基线整改计划审阅 检查变更计划",
	"baseline.change.export":          "基线整改脚本导出 导出设备命令",
	"baseline.report.export":          "导出基线巡检报告 工件",
	"baseline.check.export":           "导出基线检查结果 工件",
	"baseline.change.apply":           "基线整改人工交接 现场确认",
	"baseline.report.list":            "配置基线报告 正式巡检报告 清单 巡检历史 选择报告",
	"baseline.risk.compare":           "基线交接班 问题变化 两份报告 前后差异 新增 持续 已通过",
	"baseline.current":                "当前观测 最新尝试 采集失败 回退",
	"baseline.model":                  "配置回放 认证绑定 当时的事实",
	"baseline.members":                "批次成员 快照包含设备",
	"baseline.device.resolve":         "按设备名 资产编号 管理地址 定位单台设备 获取设备键",
	"baseline.sources":                "选择已有配置 最新快照 查找正式报告 可复验证据 采集记录",
	"baseline.assess":                 "按配置执行单设备基线巡检 逐项检查",
	"baseline.rules":                  "检查项 规则清单 依据",
	"baseline.findings":               "风险排序 豁免 未结问题 违规 偏差",
	"baseline.status":                 "基线概览 基线概况 基线总览 优先问题",
	"baseline.waivers":                "基线豁免清单 到期 未命中 豁免续期",
	"baseline.standard.show":          "正式标准 当前标准 站点标准",
	"baseline.standard.suggest":       "建议标准 生成标准建议 现网共识 推荐基线",
	"baseline.standard.preview":       "改标准 调整站点标准 修改基线标准 试算局部标准",
	"baseline.standard.save":          "确认保存标准草案 保存基线候选",
	"baseline.policy.impact":          "候选策略影响试算 标准变更 放宽 影响范围",
	"baseline.standard.explain":       "生效标准 参数来源 覆盖层 策略来源 标准要求",
	"baseline.finding.repair_preview": "整改评估 预览 如何改 关联影响 牵连 回退 阻塞 关联端口",
	"baseline.diagnose":               "解释单项偏差 诊断 依据 行号",
	"baseline.gaps":                   "基线覆盖 缺证 覆盖率 缺档 证据不足",
	"baseline.finding.recheck":        "配置复验 销项 原报告",
	"baseline.compare":                "前后对比 差异 配置变化",
	"baseline.check":                  "正式巡检 配置合规 逐项检查 符合基线 Telnet SNMP NTP SSH",
	"baseline.checks":                 "规则清单 检查项列表 支持哪些规则",
	"baseline.recheck":                "销项 整改复验 原报告",
	"fabric.impact":                   "维护影响 计划维护 影响范围 下线交换机 故障影响 下电 停机 波及",
	"fabric.locate":                   "交换网络 端点定位 物理接入",
	"fabric.port.free":                "空闲端口 可用端口 空口",
	"firemon.search":                  "访问排障 为什么被拒绝 是否放行 允许访问 访问策略 策略匹配 源目的",
	"firemon.order.verify":            "复核整单 工单复核",
	"netops.locate":                   "跨模块定位 历史观测 IP MAC 综合定位 两边位置证据",
	"netops.clock.check":              "NTP 时钟同步 时间源 配置核对 时钟偏移 stratum clock offset",
	"netops.access.check":             "有线准入 接入口认证 授权会话 802.1X dot1x MAB 接入认证",
	"netops.uplink.check":             "上联口质量 上联差错 两批次 输入错误增量 邻居 聚合变化 计数器清零",
	"netops.port.check":               "端口运行状态 基线配置 shutdown 管理状态 链路断开 单接口观测",
	"netops.diagnose":                 "终端接入排障 认证失败 授权 VLAN 无线关联 接口故障 基线诊断",
	"netops.path":                     "跨域路径 两端路径 端到端路径 跨模块路径",
	"netops.check":                    "环境巡检 综合巡检 跨模块巡检 跨系统检查 异常汇总 采集检查结果",
	"netops.inventory.list":           "环境设备清单 列出资产 设备列表 资产登记 管理地址",
	"swtele.ledger.list":              "已发布批次 最新台账 历史台账 台账列表 交换机台账",
	"swtele.ledger.diff":              "比较批次 接口变化 台账对比",
	"swtele.errors":                   "CRC FCS 丢包 丢弃 错包 接口错误 误码 输入错误 输出错误 收发错误 差错 错误计数 帧错误",
	"wireless.model":                  "固定批次 控制器概览 AP 状态 射频利用率 实测利用率下限 最小实测利用率 弱信号阈值 精确 MAC IP ap_key",
	"wireless.current":                "无线采集 最新观测 维度来源 缺测",
	"wireless.refresh":                "定向补采无线数据 按维度补采 限定控制器",

	"wireless.collection.resolve":  "无线 选择采集批次 推荐批次 可用批次 哪个采集批次 排障选批 同一批次 覆盖时间",
	"wireless.coverage":            "无线 AC 采集覆盖率 数据新鲜度 观测时间 过期 缺采 回退 复用",
	"wireless.redundancy":          "无线 全网AP 主备汇总 冗余概览 配对数量 主备关系统计 同角色冲突 单侧可见 共同登记",
	"wireless.controller.list":     "查询无线控制器 AC 清单 管理IP 管理地址 mgmt_ip 维度 最近尝试",
	"wireless.controller.get":      "无线控制器详情 指定AC状态 批次覆盖 AP许可 剩余许可证 许可余量 容量上限",
	"wireless.ap.list":             "无线AP列表 接入点清单 离线AP AP编号 AP地址 AP IP ap_id ap_ip 精确查找接入点",
	"wireless.ap.peers":            "无线 AP 主备隧道 主备配对 双隧道 对端控制器 双主冲突 双备冲突 同角色冲突 备侧副本",
	"wireless.ap.get":              "固定批次 单台AP详情 接入点状态 AP键",
	"wireless.ap.check":            "无线 AP对账 配置和运行清单差异 配置与运行差异 已登记未上线 已配置未发现 运行表缺失 控制器分组不一致 AP型号不符 AP部署核对",
	"wireless.radio.list":          "无线射频列表 信道利用率 AP射频状态 固定批次 实测噪声底",
	"wireless.bss.list":            "BSS列表 BSSID 业务集 VLAN",
	"wireless.client.list":         "无线终端列表 关联客户端 弱信号终端 RSSI 低信号",
	"wireless.client.associations": "终端关联候选 接入位置 IP对应MAC",
	"wireless.auth.sessions":       "固定批次 认证会话列表 802.1X认证会话 MAC认证会话 授权VLAN 接入VLAN",
	"wireless.client.diagnose":     "固定批次 无线终端诊断 排障 掉线",
	"wireless.assessment.list":     "无线巡检批次 检查记录 评估历史",
	"wireless.risk.list":           "无线风险列表 风险明细 巡检发现 严重级别 待核实 已确认 已观测 confirmation",
	"wireless.risk.summary":        "无线巡检风险汇总 风险概览 风险统计 风险分布 巡检摘要 风险总览",
	"wireless.config.aps":          "无线控制器 AP配置发现 已配置AP清单 分组归属 覆盖射频 离线配置 固定批次 AP配置清单 注册接入点",
	"wireless.config.services":     "无线控制器 配置发现 SSID 服务模板配置清单 VLAN 认证链 RADIUS 配置完整性",
	"wireless.radio.check":         "无线AP 射频配置与运行核对 射频信道配置 信道漂移 自动调频 射频管理状态 带宽不一致 AP组继承 实际频宽 设定频宽",
	"wireless.service.check":       "无线 BSSID 广播不一致 SSID 认证 VLAN 偏差 服务模板核对 实际广播 BSS配置",
	"wireless.risk.compare":        "无线风险对比 新增 持续 已恢复 解除 复验 复核 相比上次",

	"wireless.conflicts": "无线 IP地址冲突 IP冲突 冲突记录 重复IP 地址争用 一址多机 终端占用 同时占用 多个MAC使用同一IP",
	"baseline.coverage":  "基线覆盖 设备覆盖 缺证原因 证据覆盖 覆盖率 缺档情况",
	"swtele.ledger.fdb":  "转发表 二层转发 MAC地址表",
	"swtele.path.access": "接入链 上联到核心 跟踪接入口",
	"swtele.locate":      "接入口 终端位置 MAC定位 VLAN 交换台账",
	"swtele.route":       "路由表 下一跳 最长前缀匹配 LPM VRF",
	"wireless.auth":      "认证失败 认证记录 准入 授权 VLAN RADIUS 802.1x",
	"wireless.find":      "无线终端定位 上线位置 关联AP",
	"wireless.rf":        "无线 AP 射频干扰 同频干扰 信道拥塞 信道负载 射频忙碌 噪声 射频质量 频段质量",
	"wireless.summary":   "无线客户端统计 终端分布 数量汇总",
	"wireless.roam":      "漫游 切换 漫游经历 漫游轨迹",
}

var fullOperationName = regexp.MustCompile(`^[a-z][a-z0-9-]*(?:[._][a-z0-9_-]+)+$`)

type operationIndex struct {
	byID      map[string]catalogEntry
	byWire    map[string]string
	available map[string]bool
	postings  map[string][]posting
}

type posting struct {
	id     string
	weight int
}

func newOperationIndex(entries []catalogEntry) *operationIndex {
	idx := &operationIndex{byID: make(map[string]catalogEntry, len(entries)), byWire: map[string]string{}, available: map[string]bool{}, postings: map[string][]posting{}}
	for _, e := range entries {
		op := e.op
		// The projected schema is immutable and private to this directory. Avoid
		// copying schemas for unused operations and re-compiling on every suggestion.
		validator := sync.OnceValue(func() func(map[string]any) error {
			return operator.InputValidator(op.InputSchema)
		})
		e.validate = func(args map[string]any) error { return validator()(args) }
		idx.byID[op.ID], idx.byWire[nativeName(op.ID)] = e, op.ID
		idx.available[nativeName(op.ID)] = true
		module, action, _ := strings.Cut(op.ID, ".")
		weights := map[string]int{}
		add := func(s string, w int) {
			for _, t := range searchTerms(s) {
				weights[t] = max(weights[t], w)
			}
		}
		add(domainTerms[module], 2)
		add(op.Description, 4)
		add(strings.Join(op.Aliases, " "), 4)
		add(op.ID, 5)
		add(taskTerms[op.ID], 7)
		add(actionTerms[action], 7)
		if op.Effect == "collect" || op.Effect == "watch" {
			add("实时 在线 刷新 采集", 3)
		}
		for term, weight := range weights {
			idx.postings[term] = append(idx.postings[term], posting{op.ID, weight})
		}
	}
	return idx
}

// Chinese queries rarely contain spaces. Bigrams retain short technical nouns,
// trigrams distinguish phrases, and contiguous ASCII words preserve identifiers.
func searchTerms(text string) []string {
	var terms []string
	var latin strings.Builder
	var prev, before rune
	flush := func() {
		if latin.Len() != 0 {
			terms = append(terms, latin.String())
			latin.Reset()
		}
	}
	for _, r := range strings.ToLower(text) {
		switch {
		case unicode.Is(unicode.Han, r):
			flush()
			if before != 0 {
				terms = append(terms, string([]rune{before, prev, r}))
			}
			if prev != 0 {
				terms = append(terms, string([]rune{prev, r}))
			}
			before, prev = prev, r
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			before, prev = 0, 0
			latin.WriteRune(r)
		default:
			before, prev = 0, 0
			flush()
		}
	}
	flush()
	slices.Sort(terms)
	return slices.Compact(terms)
}

type searchHit struct {
	Operation        string         `json:"operation"`
	Tool             string         `json:"tool"`
	Source           string         `json:"source"`
	Description      string         `json:"description"`
	Effect           string         `json:"effect"`
	Permission       string         `json:"permission,omitempty"`
	Required         any            `json:"required,omitempty"`
	InputSchema      map[string]any `json:"input_schema"`
	OutputSchema     map[string]any `json:"output_schema,omitempty"`
	WireOutputSchema map[string]any `json:"wire_output_schema,omitempty"`
	Usage            string         `json:"usage,omitempty"`
}

func (e catalogEntry) hit() searchHit {
	module, _, _ := strings.Cut(e.op.ID, ".")
	// Native CLI usage can include file flags removed from the HTTP projection.
	// Limit managed hints to the command path.
	usage := e.op.Usage
	if e.permission != "" {
		usage = strings.Join(e.op.Route, " ")
	}
	return searchHit{Operation: e.op.ID, Tool: e.entrypoint(), Source: module, Description: e.op.Description,
		Effect: e.op.Effect, Permission: e.advertisedPermission(), Required: e.op.InputSchema["required"], InputSchema: e.op.InputSchema, Usage: usage}
}

type searchResult struct {
	Matches       []searchHit `json:"matches"`
	Clarification string      `json:"clarification,omitempty"`
}

func (idx *operationIndex) search(query string, limit int) searchResult {
	q := strings.ToLower(strings.TrimSpace(query))
	if id, ok := idx.byWire[q]; ok {
		q = id
	}
	if exact, ok := idx.byID[q]; ok {
		hit := exact.hit()
		hit.OutputSchema = exact.op.OutputSchema
		// A rejected call can fail before the native result version exists.
		// Keep the native contract and expose the transport envelope separately.
		hit.WireOutputSchema = wireSchema(exact.op.OutputSchema)
		return searchResult{Matches: []searchHit{hit}}
	}
	result := searchResult{Matches: []searchHit{}}
	module, _, _ := strings.Cut(strings.ReplaceAll(q, "_", "."), ".")
	if _, qualified := domainNames[module]; qualified && fullOperationName.MatchString(q) {
		return result
	}
	if question := unclearBaseline(q); question != "" {
		result.Clarification = question
		return result
	}
	if result, routed := idx.routeSwitch(q); routed {
		return result
	}
	if result, ok := idx.searchFabric(q, limit); ok {
		return result
	}
	scores := map[string]float64{}
	for _, term := range searchTerms(q) {
		rows := idx.postings[term]
		idf := math.Log1p(float64(len(idx.byID)) / float64(1+len(rows)))
		for _, p := range rows {
			scores[p.id] += float64(p.weight) * idf
		}
	}
	domains := idx.weightIntent(q, scores)
	type ranked struct {
		id    string
		score float64
	}
	ranks := make([]ranked, 0, len(scores))
	for id, score := range scores {
		ranks = append(ranks, ranked{id, score})
	}
	slices.SortFunc(ranks, func(a, b ranked) int {
		if order := cmp.Compare(b.score, a.score); order != 0 {
			return order
		}
		return cmp.Compare(a.id, b.id)
	})
	for _, r := range ranks[:min(limit, len(ranks))] {
		result.Matches = append(result.Matches, idx.byID[r.id].hit())
	}
	if domains["baseline"] && domains["wireless"] && strings.Contains(q, "报告") && (strings.Contains(q, "或") || strings.Contains(q, "一个")) {
		result.Clarification = "需要查看基线报告还是无线报告？"
	} else if missingContext.MatchString(q) {
		result.Clarification = "请补充目标设备、地址或操作范围。复核变更时请提供所属系统和工单或回执编号。"
	} else if len(ranks) == 0 {
		result.Clarification = "要查询哪个设备、数据来源或运维事项？"
	} else if len(ranks) > 1 {
		first, _, _ := strings.Cut(ranks[0].id, ".")
		second, _, _ := strings.Cut(ranks[1].id, ".")
		// ID order breaks ties for display only. Ask before choosing between
		// close results from different sources when no source was specified.
		if ranks[0].score == ranks[1].score || first != second && !domains[first] && !domains[second] && ranks[1].score >= 0.9*ranks[0].score {
			result.Clarification = "需要哪一种数据来源或操作？"
		}
	}
	return result
}

// Explicitly missing input overrides a confident vocabulary match. A device
// missing from the evidence, in contrast, is often the subject of the query.
var missingContext = regexp.MustCompile(
	`(有台|某台|某个|某条|那几个|那几台).*(怎么回事|怎么样|什么情况|查一下|有问题)|` +
		`^(请|帮我|我想|我要)?(查|查一下|看|选|选择)(个|一下|一个)?(设备|环境|系统|对象|范围)[？?。]?$|` +
		`先(请|帮我)?确认(范围|对象|目标)|没说(是)?(系统|范围|哪套)|` +
		`(我|地址|目标|范围|系统名|设备名|工单号|回执号)(还|尚)?(没|未)(有)?(告诉|提供|说明|给出|说清)|(还|尚)(没|未)(有)?告诉|` +
		`(都|我|还|尚)(没|未)(有)?(说|设备名|系统名|交换机名|接口号|工单号|回执号)`)

func explicitlyOffline(q string) bool {
	for _, phrase := range []string{"离线查询", "离线查看", "离线复查", "离线回放", "固定批次", "只看历史", "仅用已有", "不要刷新", "不要补采", "不补采", "不要采集", "不要联网", "不访问设备", "不联网"} {
		if strings.Contains(q, phrase) {
			return true
		}
	}
	return false
}

// Match standalone controller and access point abbreviations without
// treating "MAC", "ACL" or "snapshot" as wireless domain names.
var (
	wirelessDevice        = regexp.MustCompile(`\b(ac|ap)\b`)
	wirelessEvidenceNouns = strings.NewReplacer("采集批次", "批次", "采集覆盖", "覆盖", "最近采集时间", "最近时间")
	wirelessAPIP          = regexp.MustCompile(`\bap[ _-]+ip\b`)
)

func wirelessOfflineIntent(q string) bool {
	q = strings.ReplaceAll(q, " ", "")
	if strings.Contains(q, "服务模板") && (strings.Contains(q, "哪些") || strings.Contains(q, "清单")) {
		return true
	}
	for _, term := range []string{
		"射频配置", "信道漂移", "带宽不一致", "广播不一致", "服务模板核对", "配置发现", "配置完整性", "已配置ap", "对账", "部署核对", "清单差异", "未上线", "型号不符",
		"采集覆盖", "最近采集时间", "缺采", "新鲜度", "冗余概览", "单侧可见", "共同登记",
		"采集批次", "推荐批次", "可用批次", "哪个批次", "主备", "双隧道", "双主", "双备", "风险", "复验", "管理地址", "管理ip", "接入点", "ap编号", "apip", "ap地址",
		"许可", "容量", "配置与运行", "配置和运行", "弱信号", "rssi", "认证会话",
	} {
		if strings.Contains(q, term) {
			return true
		}
	}
	return false
}

func (idx *operationIndex) scopeWirelessRF(q string, scores map[string]float64) {
	const report, rows = "wireless.rf", "wireless.radio.list"
	_, visible := idx.byID[report]
	if visible && !strings.Contains(q, "固定批次") {
		return
	}
	delete(scores, report)
	for _, term := range []string{"射频干扰", "同频干扰", "信道拥塞", "信道负载", "射频忙", "噪声", "射频质量"} {
		if strings.Contains(q, term) {
			if score, ok := scores[rows]; ok {
				scores[rows] = 2 * score
			}
			return
		}
	}
}

func requestedOnline(q string) bool {
	if strings.Contains(q, "不用实时") || strings.Contains(q, "仅查") {
		return false
	}
	for _, word := range []string{"实时", "在线", "刷新", "补采", "采集"} {
		if strings.Contains(q, word) {
			return true
		}
	}
	return false
}

// A request can leave the evidence source unspecified. Explicit offline
// phrasing always wins, even when the query also names a collection.
func evidenceSourceIntent(q string, wireless bool) (offline, online bool) {
	if explicitlyOffline(q) {
		return true, false
	}
	intent := q
	if wireless {
		// These phrases name existing evidence. Keep independent verbs
		// such as 补采 or 刷新 so an explicit request is still recognized.
		intent = wirelessEvidenceNouns.Replace(strings.ReplaceAll(q, " ", ""))
	}
	if requestedOnline(intent) {
		return false, true
	}
	return wireless && wirelessOfflineIntent(q), false
}

func (idx *operationIndex) weightIntent(q string, scores map[string]float64) map[string]bool {
	// Concrete domain cues and the requested evidence source outweigh incidental
	// terms in a long provider description. Ambiguous names keep competing hits.
	domains := make(map[string]bool)
	for module, names := range domainNames {
		domains[module] = slices.ContainsFunc(names, func(n string) bool { return strings.Contains(q, n) })
	}
	apIP := wirelessAPIP.MatchString(q)
	if apIP || wirelessDevice.MatchString(q) && wirelessOfflineIntent(q) {
		domains["wireless"] = true
	}
	if domains["netdisco"] && domains["zabbix"] {
		domains = map[string]bool{"assurance": true}
	}
	mixed := strings.Contains(q, "有线") && strings.Contains(q, "无线")
	if mixed {
		domains = map[string]bool{"netops": true}
	}
	// A switch ledger cannot stand in for a Fabric wiring snapshot.
	if domains["fabric"] && !domains["swtele"] {
		delete(scores, "swtele.impact")
	}
	// An unqualified request for reviews need not concern the switch network.
	// Explicit switch questions and exact IDs were already handled above.
	delete(scores, switchReview)
	offline, online := evidenceSourceIntent(q, domains["wireless"])
	// The environment-wide RF report cannot accept a collection ID.
	// Use measured radio rows for a pinned or device-scoped RF question.
	if domains["wireless"] && !online {
		idx.scopeWirelessRF(q, scores)
		// An AP address is an inventory selector. The model's IP filter
		// applies to stations, even when that model also has an AP table.
		if score, ok := scores["wireless.ap.list"]; ok && apIP {
			scores["wireless.ap.list"] = 2 * score
		}
	}
	// "采集批次" is a noun, so boost refresh only for an explicit request.
	refresh := online && (strings.Contains(q, "刷新") || strings.Contains(q, "补采"))
	for id := range scores {
		if offline && idx.byID[id].op.Effect != "read" {
			delete(scores, id)
			continue
		}
		module, _, _ := strings.Cut(id, ".")
		if domains[module] {
			scores[id] = scores[id]*1.8 + 14
		}
		if refresh && strings.HasSuffix(id, ".refresh") {
			scores[id] *= 2
		}
		if !online && idx.byID[id].op.Effect != "read" {
			scores[id] *= 0.7
		}
	}
	idx.prioritizeBaseline(q, domains, scores)
	return domains
}
