package server

// These cues disambiguate neighboring operations. Never generate a route
// outside the identity's projected catalog. Search cannot authorize execution.
func baselineIntent(q string, domains map[string]bool) string {
	has := taskWords(q)
	report := has("报告", "巡检单")
	for domain, found := range domains {
		if found && domain != "baseline" {
			// A firewall may be the inspected device. Preserve explicit
			// Firemon requests and firewall policy queries.
			if domain == "firemon" && report && has("配置快照") && !has("firemon", "策略", "nat") {
				continue
			}
			return ""
		}
	}
	if op := managementIntent(q, has); op != "" {
		return op
	}
	if !has("执行", "下发", "补采", "导出", "审批", "生成计划") {
		switch {
		case has("基线", "标准") && has("豁免") && has("到期", "过期", "续期", "清单", "未命中", "豁免列表"):
			return "baseline.waivers"
		case has("基线概览", "基线概况", "基线总览", "基线优先问题"):
			return "baseline.status"
		case has("标准", "基线") && has("标准建议", "建议标准", "推荐标准", "现网共识", "推荐基线", "共识建议"):
			return "baseline.standard.suggest"
		case has("当前标准", "站点标准", "正式标准") && !has("来源", "试算", "修改", "比较", "影响", "放宽", "回退", "发布", "保存"):
			return "baseline.standard.show"
		case has("试算", "新标准", "候选策略") && has("影响", "放宽", "比较", "试算"):
			return "baseline.policy.impact"
		case has("生效标准", "标准来源", "策略来源", "参数来源", "哪一层", "哪层", "覆盖层"):
			return "baseline.standard.explain"
		case has("整改预览", "整改评估", "怎么改", "如何改", "整改影响", "关联整改", "牵连") && (domains["baseline"] || report || has("偏差", "整改")):
			return "baseline.finding.repair_preview"
		}
	}
	if op := storedObservation(has); op != "" {
		return op
	}
	return baselineRequest(q, has, domains["baseline"], report)
}

type containsWord func(...string) bool

// Distinguish an evidence selection from the operation it prepares for.
// Prefer a named historical model to its live operational counterpart.
func storedObservation(has containsWord) string {
	switch {
	case has("刷新", "补采", "下发", "导出", "审批", "变更计划", "执行"):
		return ""
	case has("重名", "同名", "名字", "名称") && has("设备", "交换机", "资产") && has("几台", "匹配", "命中", "定位"):
		return "baseline.device.resolve"
	case has("批次", "快照") && has("成员", "设备清单", "包含哪些设备", "哪些设备在"):
		return "baseline.members"
	case has("模型", "解析") && has("保存", "回放", "固定批次"):
		return "baseline.model"
	case has("基线", "配置") && has("批次") && has("结束时间", "批次列表", "几轮", "历次"):
		return "baseline.collections"
	case has("复验", "销项") && has("哪些", "哪份", "候选", "可选") && has("证据", "快照", "配置", "备份"):
		return "baseline.sources"
	case has("基线", "合规") && has("能查", "可查", "支持", "默认") && has("哪些", "清单", "专项", "检查项"):
		return "baseline.rules"
	case has("报告", "巡检", "基线") && has("缺资料", "缺少观测", "无法判断", "没法下结论", "证据不全", "缺的观测"):
		return "baseline.gaps"
	case has("运行", "会话", "实时", "链路") && has("核对", "联查", "一致", "同步", "状态", "对照"):
		return operationalReview(has)
	}
	return ""
}

func operationalReview(has containsWord) string {
	switch {
	case has("ntp", "时钟", "时间源", "授时"):
		return "netops.clock.check"
	case has("准入", "授权", "认证方式") && has("端口", "接入", "接口", "会话"):
		return "netops.access.check"
	case has("端口", "链路", "接口") && has("配置", "管理状态"):
		return "netops.port.check"
	}
	return ""
}

func baselineRequest(q string, has containsWord, named, report bool) string {
	shift := has("交接班", "班次", "上个班", "上一班", "本班", "当班", "值班交接") || report && has("交班", "换班")
	config := has("配置", "时区", "时间源", "ntp", "偏差", "违规")
	if !named && !shift && !config && !(report && has("快照", "配置批次")) && !has("正式巡检", "正式报告", "基线", "备份", "设备键", "资产编号", "没检查") {
		return ""
	}
	switch {
	case has("现场", "人工", "操作员") && has("整改", "执行") && has("交接", "确认", "执行"):
		return "baseline.change.apply"
	case has("补采", "刷新") && !explicitlyOffline(q) && requestedOnline(q):
		return "baseline.refresh.one"
	case has("导出", "执行", "下发", "生成计划", "整改计划", "试算", "导入", "脚本"):
		return ""
	case has("可供复验", "复验证据", "可复验", "复验资格"):
		return "baseline.sources"
	case has("复验", "销项", "关单", "结案", "修好", "修复了", "修完", "已修复", "重新核验", "是否解决"):
		return "baseline.finding.recheck"
	case has("链路", "管理状态", "时钟同步", "授权会话"):
		return ""
	}
	// An explicit daily patrol can mention missing reports or a difference
	// since the previous shift without asking for a formal report comparison.
	if named && has("日常巡检", "例行巡检", "基线巡检", "班巡检", "基线例检") &&
		!has("正式报告", "正式巡检", "巡检报告", "巡检历史", "覆盖", "漏检", "巡检资料", "例检资料") {
		return "baseline.patrol"
	}
	if op := comparisonIntent(has, shift, report); op != "" {
		return op
	}
	switch {
	case has("缺证", "覆盖率", "证据不足", "缺档", "无法判定", "没检查", "覆盖多少", "缺少证据", "覆盖了"):
		return "baseline.gaps"
	case has("为什么", "解释", "依据", "排查建议", "行号", "追溯") && (named || config):
		return "baseline.diagnose"
	case has("违规", "豁免", "未结", "严重度", "严重性", "最多", "分组", "排序", "风险", "优先处理"):
		return "baseline.findings"
	case report:
		return "baseline.report.list"
	}
	return baselineSourceIntent(has)
}

// A report paired with a snapshot refers to one device. A change of
// shift or two report periods refers to the population of findings.
func comparisonIntent(has containsWord, shift, report bool) string {
	change := has("差异", "对比", "比较", "前后", "变化", "区别", "差在", "不同", "变了", "对一遍")
	if change && (has("对象", "新配置", "配置变化") || report && has("快照", "配置批次")) {
		return "baseline.compare"
	}
	periods := has("相比", "上次", "两份", "两次", "前后") || has("昨天", "昨日", "上周", "上月") && has("今天", "今日", "本周", "本月")
	if shift || periods && (change || has("新问题", "新增", "持续", "一直存在", "消失")) {
		return "baseline.risk.compare"
	}
	if change && report {
		return "baseline.compare"
	}
	return ""
}

func baselineSourceIntent(has containsWord) string {
	switch {
	case has("检查项列表", "检查项清单", "规则清单", "基线规则", "哪些规则") || has("检查项") && has("哪些", "支持", "列表", "清单"):
		return "baseline.rules"
	case has("回退", "采集尝试", "当前观测", "当前证据"):
		return "baseline.current"
	case has("批次") && has("成员", "哪些设备", "有哪些设备"):
		return "baseline.members"
	case has("采集批次", "历史批次") && !has("固定批次"):
		return "baseline.collections"
	case has("认证绑定", "模型表", "回放模型", "当时保存"):
		return "baseline.model"
	case has("重新评估", "符合", "是否合规", "核查", "离线检查", "执行巡检", "单项检查"):
		return "baseline.assess"
	case has("快照", "已有配置", "可信观测", "备份", "证据来源", "配置证据") || has("配置") && has("可用", "能用", "可供"):
		return "baseline.sources"
	case has("设备键", "设备名", "资产编号", "管理地址", "资产id") || has("设备", "交换机", "路由器") && has("配置"):
		return "baseline.device.resolve"
	}
	return ""
}

func (idx *operationIndex) prioritizeBaseline(q string, domains map[string]bool, scores map[string]float64) {
	preferred := baselineIntent(q, domains)
	// A negative clause must also exclude the generic lexical fallback.
	for id := range scores {
		if requiresBaselineConsent(id) && id != preferred {
			delete(scores, id)
		}
	}
	if requiresBaselineConsent(preferred) {
		if _, ok := idx.byID[preferred]; !ok {
			clear(scores)
			return
		}
	}
	if preferred == "" {
		return
	}
	// Unavailable evidence is not an invitation to collect or start a change.
	readonly := !requiresBaselineConsent(preferred) && preferred != "baseline.refresh.one" && preferred != "baseline.change.apply"
	var best float64
	for id, score := range scores {
		if readonly && idx.byID[id].op.Effect != "read" {
			delete(scores, id)
			continue
		}
		best = max(best, score)
	}
	if _, ok := idx.byID[preferred]; ok {
		scores[preferred] = best*1.2 + 1
	}
}
