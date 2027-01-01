package server

import (
	"regexp"
	"strings"
)

// Ignore declined reads up to a clause boundary or a new explicit "only"
// request. Failures like 拿不到IP and 上不了网 remain symptoms.
var (
	negatedDutyRead = regexp.MustCompile(`(不(要|用|想|必|需要)?|无需|别)(看|查|列|排查|核对|汇总|处理)[^，。！？；、,;?!只仅]*`)
	onlyDutyRead    = regexp.MustCompile(`(只|仅)(想|需|需要|要)?(看|查|列|核对|对照)`)
)

func declinedWirelessTable(clause, tail string) bool {
	if m := negatedDutyRead.FindStringIndex(clause); m == nil || m[0] != 0 {
		return false
	}
	detail := strings.TrimSpace(tail)
	for _, name := range []string{"认证记录", "认证会话", "授权记录", "ap列表", "ap清单", "接入点列表", "接入点清单", "漫游轨迹"} {
		if strings.HasPrefix(detail, name) {
			return true
		}
	}
	return false
}

// Resolve a job before scoring vocabulary. A complaint about Wi-Fi and a
// request for a specific saved table must not share the same default reader.
func (idx *operationIndex) wirelessDuty(q string) (searchResult, bool) {
	request := negatedDutyRead.ReplaceAllString(q, " ")
	subject := taskWords(request)
	wireless := subject("无线", "wifi", "wi-fi", "wlan", "接入点", "漫游") || wirelessDevice.MatchString(request)
	if !wireless && !(subject("全局", "跨域", "所有模块", "全网") && subject("值班", "交接班", "当班")) {
		return searchResult{}, false
	}
	// Keep the original text for the account and online-access checks.
	has := taskWords(q)
	if !explicitlyOffline(q) && has("补采", "刷新", "执行", "踢下线", "拉黑", "下发", "实时查询") {
		return searchResult{}, false
	}
	op := dutyOperation(strings.Join(strings.Fields(request), ""), wireless)
	if op == "" {
		return searchResult{}, false
	}
	entry, ok := idx.byID[op]
	if op == diagnosisID && has("账号", "帐号") {
		props, _ := entry.op.InputSchema["properties"].(map[string]any)
		if props["account"] == nil {
			return searchResult{Matches: []searchHit{}, Clarification: "当前范围无法按账号定位。请提供终端 IP 或完整 MAC。"}, true
		}
	}
	if op == diagnosisID && !ok {
		// A site-scoped caller can still inspect its own wireless evidence.
		// Do not disclose the absent composite reader or suggest a refresh.
		entry, ok = idx.byID["wireless.client.associations"]
		if !ok {
			entry, ok = idx.byID["wireless.client.diagnose"]
		}
	}
	if !ok || entry.op.Effect != "read" {
		return searchResult{}, false
	}
	return searchResult{Matches: []searchHit{entry.hit()}}, true
}

func dutyOperation(request string, wireless bool) string {
	has := taskWords(request)
	cross := has("跨域", "跨模块", "全局", "所有模块", "交换机", "同上联", "共同上联", "上联告警")
	shift := has("值班", "当班", "交班", "接班", "值守", "交接", "归并", "合并", "事件优先级")
	if wireless {
		// "认证记录有异常，只看 AP 清单" names two tables but requests one.
		read := has
		if only := onlyDutyRead.FindStringIndex(request); only != nil {
			read = taskWords(request[only[0]:])
		}
		if op := requestedWirelessRead(read); op != "" {
			return op
		}
		// Let the catalog choose among the remaining fixed-batch readers.
		if has("固定批次", "有线和无线", "无线和有线") {
			return ""
		}
		// A handover can describe the speaker's role. A request for grouped
		// incident counts, on the other hand, is explicitly about the shift.
		rollup := has("汇总", "归并", "合并", "优先级", "共同", "关联告警") && has("告警", "事件")
		if !rollup && wirelessComplaint(has) {
			return diagnosisID
		}
		shift = shift || rollup || has("优先处理", "先处理") || has("巡检") && has("新增", "恶化", "优先级")
	}
	if cross && (shift || has("上联告警")) {
		return overviewID
	}
	if wireless && shift {
		return "wireless.patrol"
	}
	return ""
}

func requestedWirelessRead(has containsWord) string {
	switch {
	case has("位置证据"):
		return "netops.locate"
	case has("通信路径", "端到端路径"):
		return pathID
	case has("漫游轨迹", "漫游经历", "漫游历史"):
		return "wireless.roam"
	case has("认证会话", "认证记录", "授权记录"):
		return "wireless.auth.sessions"
	case has("关联候选", "全部关联", "多重关联"):
		return "wireless.client.associations"
	case has("采集失败", "采集覆盖", "采集缺口", "缺采", "没采到", "没有采到", "未采到") || has("采集") && has("控制器不可达"):
		return "wireless.coverage"
	case has("巡检", "复验") && (has("几次") || has("批次", "基线") && !has("对比", "比较", "是否恢复")):
		return "wireless.assessment.list"
	case has("风险汇总", "风险概览", "风险分布", "风险统计"):
		return "wireless.risk.summary"
	case has("风险列表", "风险明细"):
		return "wireless.risk.list"
	case has("复验", "风险对比", "整改") && has("恢复", "风险"):
		return "wireless.risk.compare"
	case has("主备", "冗余", "双隧道", "堆叠") && has("预期", "全网", "声明", "概览", "单侧", "堆叠", "重复", "去重"):
		return "wireless.redundancy"
	case has("双主", "双备", "主备隧道", "主备对端"):
		return "wireless.ap.peers"
	case has("ap清单差异", "ap对账", "ap部署核对"):
		return "wireless.ap.check"
	case has("已配置ap清单", "ap配置清单"):
		return "wireless.config.aps"
	case has("ap清单", "ap列表", "接入点清单", "接入点列表"):
		return "wireless.ap.list"
	}
	return ""
}

func wirelessComplaint(has containsWord) bool {
	return has("报障", "连不上", "连接失败", "登录失败", "认证失败", "无法登录", "上不了网", "不能上网", "无法上网",
		"网速慢", "速度慢", "加载慢", "很慢", "太慢", "特别慢", "非常慢", "卡顿", "转圈", "时好时坏", "一会儿好一会儿坏", "一会好一会坏",
		"掉线", "断网", "断线", "断连", "断开", "频繁断", "经常断", "老是断", "断了", "时断时续", "切换失败", "漫游异常",
		"地址异常", "拿不到", "获取不到", "dhcp失败", "不可达", "无法访问", "访问不了", "打不开") ||
		has("只能访问", "只能上") && has("内网", "外网") ||
		has("正在获取", "一直在获取", "一直获取") && has("ip", "地址")
}
