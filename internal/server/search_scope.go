package server

import (
	"regexp"
	"slices"
	"strings"
)

// A provider name next to an exclusion verb is a constraint, not a relevance
// signal. Keep this separate from "不要采集" and other action constraints.
const providerPattern = `(?:防火墙|无线|基线|交换机|交换遥测|交换台账|地址管理|数据中心|(?:wireless|wlan|wifi|swtele|firemon|fabric|vxlan|bam|dns|ipam|baseline|zabbix|netdisco)\b)`

var (
	providerDirective = regexp.MustCompile(`((?:只|仅)(?:查询|查看|核对|复核|复查|复盘|看|查)|排除|跳过|不包括|不包含|(?:不|别|不要|不用|无需|不需要)(?:查询|查看|核对|复核|复查|复盘|看|查|用))\s*(` +
		providerPattern + `(?:\s*(?:、|与|和|及|以及|或|还有)\s*` + providerPattern + `)*)`)
	providerWord       = regexp.MustCompile(providerPattern)
	substituteEvidence = regexp.MustCompile(`^[^，。！？；,!?;]{0,24}(替代|代替|抵消|补齐|取代|冒充|当作|推断|证明)`)
)

type searchScope struct {
	only     map[string]bool
	exclude  map[string]bool
	action   string
	overview bool
}

func providerName(word string) string {
	switch word {
	case "无线", "wifi", "wlan":
		return "wireless"
	case "交换机", "交换遥测", "交换台账":
		return "swtele"
	case "防火墙":
		return "firemon"
	case "基线":
		return "baseline"
	case "数据中心", "vxlan":
		return "fabric"
	case "地址管理", "dns", "ipam":
		return "bam"
	}
	return word
}

func parseSearchScope(q string) (string, searchScope, bool) {
	matches := providerDirective.FindAllStringSubmatchIndex(q, -1)
	if len(matches) == 0 {
		return q, searchScope{}, true
	}
	scope := searchScope{only: make(map[string]bool), exclude: make(map[string]bool)}
	var clean strings.Builder
	offset := 0
	for _, m := range matches {
		verb := q[m[2]:m[3]]
		// "不要用甲的证据代替乙" constrains a conclusion, not its sources.
		if strings.HasSuffix(verb, "用") && substituteEvidence.MatchString(q[m[1]:]) {
			continue
		}
		selected := scope.only
		if !strings.HasPrefix(verb, "只") && !strings.HasPrefix(verb, "仅") {
			// A declined table ("不看无线认证记录") leaves other
			// wireless reads available. A bare provider remains excluded.
			if providerName(q[m[4]:m[5]]) == "wireless" && declinedWirelessTable(q[m[0]:], q[m[1]:]) {
				continue
			}
			selected = scope.exclude
			clean.WriteString(q[offset:m[0]])
			clean.WriteByte(' ')
			offset = m[1]
		}
		for _, word := range providerWord.FindAllString(q[m[4]:m[5]], -1) {
			selected[providerName(word)] = true
		}
	}
	for provider := range scope.only {
		if scope.exclude[provider] {
			return "", scope, false
		}
	}
	clean.WriteString(q[offset:])
	q = strings.TrimSpace(clean.String())
	scope.overview = len(scope.only) == 1 && len(scope.exclude) == 0 && strings.Contains(q, "总览")
	return q, scope, true
}

// Aggregate duty reports accept one module, not a list or exclusions. Never
// suggest an unfiltered overview when the caller has ruled out a provider.
func (s searchScope) clarification() string {
	if len(s.only) == 0 && len(s.exclude) > 0 {
		return "已排除指定来源，请明确本次只查询哪个模块。"
	}
	if len(s.only) > 1 {
		return "请逐个模块查询，本次先看哪个模块？"
	}
	return ""
}

func (s searchScope) allows(id string) bool {
	module, action, _ := strings.Cut(id, ".")
	if s.exclude[module] {
		return false
	}
	return len(s.only) == 0 || (s.only[module] || s.overview && module == "netops") &&
		(s.action == "" || action == s.action)
}

func (s searchScope) constrain(r searchResult) searchResult {
	r.Matches = slices.DeleteFunc(r.Matches, func(hit searchHit) bool { return !s.allows(hit.Operation) })
	if len(r.Matches) == 0 && (len(s.only) > 0 || len(s.exclude) > 0) {
		r.Clarification = "当前范围内没有匹配的操作，请核对查询范围和权限。"
	}
	return r
}

// A named report is constrained by both module and action. A generic
// overview or an unrelated read cannot substitute for a hidden report.
func (idx *operationIndex) workflow(q string, limit int, scope searchScope) (searchResult, bool) {
	if scope.action != "" {
		for module := range scope.only {
			if idx.byID[module+"."+scope.action].op.Effect != "read" {
				return searchResult{Matches: []searchHit{}}, true
			}
		}
	}
	if scope.action == "patrol" || caseHandoff(q) {
		return searchResult{}, false
	}
	if scope.action == "" {
		if id := switchEvidenceRead(q, scope.only["swtele"]); id != "" {
			result := idx.requestedRead(id)
			if len(result.Matches) > 0 {
				result.Clarification = switchScopeQuestion(q)
			}
			return result, true
		}
		if id := listReadIntent(q); id != "" {
			return idx.requestedRead(id), true
		}
	}
	if accessIncident(q) {
		return searchResult{}, false
	}
	if result, routed := idx.routeSwitch(q); routed {
		return result, true
	}
	if scope.action != "" {
		return searchResult{}, false
	}
	return idx.searchFabric(q, limit)
}

// A request to enumerate existing objects is not a request to build a
// template, assess devices or look up a single IP. Keep competing domains,
// mutations and online refreshes in their specialized routes.
func listReadIntent(q string) string {
	has := taskWords(q)
	if !has("哪些", "列出", "列举", "罗列", "清单", "目录", "列表", "种类") ||
		requestedOnline(q) && !explicitlyOffline(q) || mutatingIntent.MatchString(q) ||
		has("生成", "导入", "导出", "执行", "下发", "审批", "缺证", "缺失", "覆盖率", "查询详情") {
		return ""
	}
	domains, _ := intentDomains(q)
	if len(domains) != 1 {
		return ""
	}
	switch {
	case domains["fabric"] && has("布线模板", "接线模板", "布线的模板", "接线的模板"):
		return "fabric.template.list"
	case domains["baseline"] && has("检查主题", "检查专项", "规则主题", "检查项分类", "检查类别", "检查分类"):
		return "baseline.checks"
	case domains["bam"] && has("网络", "网段", "子网") && !has("dns", "dhcp", "主机", "空闲", "地址池", "ipv6", "地址块", "地址清单") && !endpointTarget.MatchString(q):
		return "bam.ipam.network.list"
	}
	return ""
}

func (idx *operationIndex) requestedRead(id string) searchResult {
	entry, ok := idx.byID[id]
	if !ok || entry.op.Effect != "read" {
		return searchResult{Matches: []searchHit{}, Clarification: "当前目录没有匹配的只读查询，请核对范围和权限。"}
	}
	return searchResult{Matches: []searchHit{entry.hit()}}
}
