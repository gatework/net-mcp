package server

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gatework/netops-cli/suite"
)

func dutySuiteIndex() *operationIndex {
	var entries []catalogEntry
	for _, op := range suite.Operations() {
		entries = append(entries, catalogEntry{op: op})
	}
	return newOperationIndex(entries)
}

// Keep the holdout separate from development and the known regression cases.
// These tests exercise deterministic discovery, not model behavior.
func TestWirelessDutyTickets(t *testing.T) {
	idx := dutySuiteIndex()
	for _, tc := range []struct {
		set     string
		minimum int
		exact   bool
	}{
		{"development", 40, false},
		{"holdout", 16, false},
		{"challenges", 20, true},
	} {
		t.Run(tc.set, func(t *testing.T) {
			f, err := os.Open(filepath.Join("..", "..", "testdata", "wireless-duty", tc.set+".tsv"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			r := csv.NewReader(f)
			r.Comma = '\t'
			r.FieldsPerRecord = 3
			rows, err := r.ReadAll()
			if err != nil || len(rows)-1 < tc.minimum {
				t.Fatal("ticket set", err)
			}
			var correct, asked int
			for _, row := range rows[1:] {
				got := idx.search(row[2], 5)
				if got.Clarification != "" {
					asked++
				}
				if top := firstDutyMatch(got); top == row[1] {
					correct++
				} else {
					t.Logf("%s: got %s, want %s", row[0], top, row[1])
				}
				if slices.ContainsFunc(got.Matches, func(hit searchHit) bool { return hit.Effect != "read" }) {
					t.Errorf("%s: offline request suggested a non-read", row[0])
				}
			}
			n := len(rows) - 1
			t.Logf("%d tickets, %d first choices correct, %d clarifications", n, correct, asked)
			if correct*100 < 95*n || asked*100 > 5*n || tc.exact && correct != n {
				t.Error("duty routing threshold missed")
			}
		})
	}
}

func TestDutySearchRestrictedCatalog(t *testing.T) {
	t.Parallel()
	idx := newOperationIndex([]catalogEntry{{op: sampleOperation("wireless.client.associations", "read")}, {op: sampleOperation("wireless.refresh", "collect")}})
	if got := idx.search("用户报障，WiFi 上不了网", 3); len(got.Matches) != 1 || got.Matches[0].Operation != "wireless.client.associations" {
		t.Fatal(got)
	}
	if got := idx.search("无线账号无法登录", 3); len(got.Matches) > 0 || got.Clarification == "" {
		t.Fatal("missing account grant")
	}
}

func TestExplicitQuestionOutranksSymptom(t *testing.T) {
	t.Parallel()
	idx := newOperationIndex([]catalogEntry{{op: diagnosisTestOperation()}})
	for _, q := range []string{"无线终端掉线，想看有线和无线的位置证据", "反复断开，查看无线漫游轨迹", "无线连接失败，只要认证记录"} {
		if _, handled := idx.wirelessDuty(q); handled {
			t.Errorf("explicit question overridden: %s", q)
		}
	}
}

func TestWirelessDutyIntentPriority(t *testing.T) {
	t.Parallel()
	idx := dutySuiteIndex()
	for _, tc := range []struct{ query, want string }{
		{"接班，不看无线认证记录，只列 AP 列表", "wireless.ap.list"},
		{"无线交接班，不看 AP 清单，只查授权记录", "wireless.auth.sessions"},
		{"值班期间无线慢，只想看漫游轨迹", "wireless.roam"},
		{"用户无线掉线，交班时请核对端到端路径", "netops.path"},
		{"值班处理无线掉线，请合看有线和无线的位置证据", "netops.locate"},
		{"无线值守，用户无法访问业务，请联查交换机", diagnosisID},
		{"无线值班，不用排查掉线，按站点汇总告警", "wireless.patrol"},
		{"跨域交接班，汇总无线和交换机的掉线告警", overviewID},
		{"无线值班，固定批次查已配置 AP 清单", "wireless.config.aps"},
		{"无线交接班，只核对 AP 清单差异", "wireless.ap.check"},
		{"无线值班，先查控制器采集失败，再核对用户掉线", "wireless.coverage"},
		{"无线值班，手机连上后一直在获取地址", diagnosisID},
		{"无线接班，单看已确认风险明细", "wireless.risk.list"},
		{"无线交接，查看风险汇总", "wireless.risk.summary"},
		{"无线值班，不查认证会话只看 AP 清单", "wireless.ap.list"},
		{"无线值班，查看认证记录，不看 AP 清单", "wireless.auth.sessions"},
		{"无线认证记录存在冲突，交班时仅列 AP 清单", "wireless.ap.list"},
		{"无线值班，用户频繁断连，只查授权记录", "wireless.auth.sessions"},
	} {
		got := idx.search(tc.query, 3)
		if len(got.Matches) == 0 || got.Matches[0].Operation != tc.want || got.Matches[0].Effect != "read" {
			t.Errorf("%q: expected %q, got %q", tc.query, tc.want, firstDutyMatch(got))
		}
	}
}

func firstDutyMatch(got searchResult) string {
	if len(got.Matches) == 0 {
		return ""
	}
	return got.Matches[0].Operation
}

func TestWirelessDutyStaysInScope(t *testing.T) {
	t.Parallel()
	idx := newOperationIndex([]catalogEntry{
		{op: diagnosisTestOperation()},
		{op: sampleOperation("wireless.patrol", "read")},
		{op: sampleOperation("wireless.auth.sessions", "read")},
		{op: sampleOperation("wireless.ap.list", "read")},
		{op: sampleOperation(overviewID, "read")},
	})
	for _, q := range []string{
		"交换机值班，接入端口老是断", "值班，查询 MAC 变动", "交班，ACL 导致网页特别慢",
		"交班，不看无线 AP 清单，仅查交换机端口",
		"无线用户掉线，请补采终端数据", "值班，请刷新无线认证记录", "在线补采 AP 列表",
	} {
		if _, handled := idx.wirelessDuty(q); handled {
			t.Errorf("duty overrode %q", q)
		}
	}
}
