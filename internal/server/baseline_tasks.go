package server

import (
	"regexp"
	"strings"
)

// A position belongs to what the user was shown, not to a new ranking.
// An assistant with no visible list must ask before resolving the position.
var ordinalRequest = regexp.MustCompile(`^(请|帮我)?(展开|看看|查看|看下|打开|分析|下钻)?(上面|刚才|上一个列表中)?第[一二三四五六七八九十百两0-9]+(条|项|个|组|台)(详情|问题|设备|记录)?[吧。？? ]*$`)

func taskWords(q string) containsWord {
	return func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(q, w) {
				return true
			}
		}
		return false
	}
}

func unclearBaseline(q string) string {
	if ordinalRequest.MatchString(q) {
		return "请沿用刚才展示的列表及对应引用。没有上一页时，请先指定报告或列表。"
	}
	has := taskWords(q)
	signal := has("基线", "标准", "ntp", "时间源", "日志服务器", "syslog")
	if !signal {
		return ""
	}
	choice := has("改标准", "修改标准", "调整标准", "改基线") && has("改设备", "整改设备", "改配置") && has("还是", "或者", "或是", "同时")
	target := has("改为", "改成", "换成", "改到", "调成", "更改", "修改", "调整") && !has("基线", "标准", "以后", "配置", "设备", "整改", "正式要求", "规定", "策略")
	if choice || target || has("改一下基线", "改下基线", "改一下标准") {
		return "要调整今后的检查标准，还是按现行标准整改设备？"
	}
	return ""
}

// Only a direct, present-tense instruction is a positive search signal.
// Matching the entire request keeps conditions, reported speech, negations,
// questions and later qualifications out of the write recommendations.
// Discovery does not substitute for consent on the transport.
var (
	confirmPlan  = regexp.MustCompile(`^(我|本人)?(确认|同意)[，,]?(请)?(按(本次|刚才的|上述)预览)?(生成|制定|创建)(基线)?(整改|修复)计划[。！!]?$`)
	confirmDraft = regexp.MustCompile(`^(我|本人)?(确认|同意)((本次|刚才的|上述)试算)?[，,]?(请)?保存(为)?(标准草案|候选标准|基线候选|基线草案|草案)[。！!]?$`)
)

func managementIntent(q string, has containsWord) string {
	normalized := strings.Join(strings.Fields(q), "")
	switch {
	case confirmPlan.MatchString(normalized):
		return issuePlan
	case confirmDraft.MatchString(normalized) && has("标准", "基线", "试算"):
		return saveStandard
	case has("整改计划", "修复计划") && has("生成", "创建", "制定", "确认", "同意") && !has("执行", "下发"):
		return "baseline.finding.repair_preview"
	case has("标准", "基线", "试算") && has("保存") && has("草案", "候选", "试算"):
		return "baseline.standard.preview"
	case has("待验", "没验完", "未验收", "还没验", "待核验", "未核验", "待复验", "人工验收") && has("整改", "基线", "站点", "工单", "验收", "待验明细"):
		return "baseline.status"
	}
	if has("下发", "执行", "导出", "采集", "补采", "审批", "发布", "回退") {
		return ""
	}
	switch {
	case has("整改计划", "修复计划") && has("不要生成", "先预览", "预览", "不生成", "仅看", "只看", "先看看"):
		return "baseline.finding.repair_preview"
	case has("整改") && has("没完成", "未完成", "还没处理", "还未处理", "未解决", "剩余", "还剩"):
		return "baseline.status"
	case has("全网", "所有站点", "整个环境", "全公司") && has("不符合", "不合规", "哪些配置", "基线问题"):
		return "baseline.status"
	case has("基线问题") && has("今天", "需要处理", "待处理"):
		return "baseline.status"
	case has("基线", "标准", "ntp") && has("不符合", "不合规", "偏差", "违规") && has("哪些", "整理", "列出", "筛选", "清单"):
		return "baseline.findings"
	case has("设备", "交换机", "站点", "园区", "基线", "ntp") && has("应该怎么配置", "应该如何配置", "现行标准", "现在要求是什么", "应该配什么") && !has("整改", "改成", "改为", "符合"):
		return "baseline.standard.show"
	case has("标准", "基线", "草案") && has("保存") && !has("保存的", "保存过", "保存了", "已保存"):
		return "baseline.standard.preview"
	case has("设备", "交换机", "配置", "ntp", "标准", "基线"):
		return changeDirection(has)
	}
	return ""
}

func changeDirection(has containsWord) string {
	device := has("改设备", "整改设备", "改交换机", "整改交换机", "改配置", "修改设备配置", "修改设备的", "整改偏差", "现行基线整改")
	keepDevice := has("不要改设备", "不改设备", "别改设备", "不要整改设备", "不要修改设备配置", "不改配置", "别动设备")
	keepStandard := has("不要改标准", "不改标准", "别改标准", "不想改标准", "不要修改标准", "不调整标准", "不改基线")
	if !keepDevice && (device || has("符合当前要求", "符合当前标准", "符合现行", "符合基线要求", "改成当前标准", "改为当前标准", "改成现行标准", "改为现行标准")) {
		return "baseline.finding.repair_preview"
	}
	if keepStandard {
		return "baseline.standard.show"
	}
	if has("以后", "今后", "统一使用") && has("ntp", "授时", "日志服务器", "syslog", "时间源") && has("使用", "采用", "换成", "调整", "改用", "以后用", "今后用") {
		return "baseline.standard.preview"
	}
	if has("标准", "基线") && has("改为", "改成", "改标准", "调整站点", "试算局部", "修改基线", "改站点", "调整基线", "修改标准", "调整标准", "改基线", "换成") {
		return "baseline.standard.preview"
	}
	return ""
}
