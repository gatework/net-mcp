package server

const baselineRouting = " 查询遵循当前环境和授权设备范围。询问最新配置时，在 baseline_snapshot_list 传入 select 和 kind=configuration，再用 baseline_snapshot_show 比较同一范围每个成员的 observed_at。若要列出整批缺档成员，对选定 ID 再查一次完整详情。时间不全、持平或交错时列出候选。报告所用快照 ID，后续检查传同一 snapshot。显式指定 runtime 时按完整配置命令回放并列出缺证。明确检查项时直接用 baseline_check，未限定单台设备时使用所选环境的授权范围。覆盖率和缺证原因用 baseline_coverage，已有检查规则清单用 baseline_checks，临时策略用 baseline_check_trial。原报告的逐项销项用 baseline_recheck，原执行的设备回读用 baseline_change_verify。"

var baselineWorkflows = []workflowPrompt{
	{"baseline_evidence", "选择基线配置证据", "scope", "设备范围、快照 ID 或备份目录", "用 baseline_snapshot_list 和 baseline_snapshot_show 确定配置快照，核对环境、设备身份、视图、观测时间和缺档成员。明确指定运行快照时核对完整配置命令及回执。需导入备份时先用 baseline_cache_import_preview 查看设备和缺项。需要新采集时再按授权调用 baseline_collect。"},
	{"baseline_inspection", "日常合规巡检", "scope", "审计范围、专项或检查项", "用 baseline_checks 查专项及规则 ID，按相同快照调用 baseline_check 或 baseline_report。分别报告适用目标、未豁免违规、已豁免、不支持、不适用、停用及证据不足。不要为不支持、不适用、停用或豁免项重复采集。列出优先处理的设备和检查项，附脱敏配置行。后续需复验时保留原生 JSON 报告工件。"},
	{"baseline_diagnosis", "定位设备与接口偏离", "target", "设备、接口、规则或已有报告", "用 baseline_explain 核对指定设备的生效规则、参数及证据行。排查准入接口时指定设备、完整接口名或缩写，并核对端口角色和邻接证据。用 baseline_coverage 解释缺少的厂商能力。只有单端描述时，报告线索及待核查的对端。"},
	{"baseline_policy", "调查共识与试算候选策略", "request", "设备范围、共识阈值或候选策略工件", "用 baseline_survey 查看配置分布，并说明适用设备、已观测和未知的数量。需要策略草案时用 baseline_survey_draft。对候选 YAML 只用 baseline_check_trial 离线评估，报告试算用途、策略摘要和证据范围。正式巡检、销项与整改均使用环境策略。"},
	{"baseline_remediation", "整改设计与逐项复验", "reference", "原报告、目标工件、计划摘要或执行 ID", "用 baseline_capabilities 核对平台对该规则的脚本、执行和回读能力。离线设计用 baseline_change_plan，传同一摘要给 baseline_change_show，逐阶段列出命令、依赖、回读和回退条件。核对 readiness 和 reasons。review_only 仅供审阅，当前无自动下发资格。请求人工执行时用 baseline_change_apply 取得本机命令，由操作者核对完整摘要和已批准的工单。对原报告按更新且独立核验的配置快照或新采集用 baseline_recheck 分别列出配置已修复、仍未关闭、对象缺失、不适用、已豁免、策略变化与证据不足。缓存复用或回退只供参考。配置已修复不代表业务已恢复，业务恢复另验。已有原执行回执且用户要求联机核实时，用 baseline_change_verify。"},
}

const baselineAIRouting = " 用 baseline_current 查证据状态，按 baseline_collections 和 baseline_members 固定批次和设备键。用 baseline_rules 核对规则，baseline_assess 离线巡检，baseline_gaps 单列缺证。用 baseline_findings 按风险顺序列出问题，把同一来源、device_key 和 finding_id 交给 baseline_diagnose。续页保持条件不变，传回 revision 和 next_offset 作为 offset。用 baseline_compare 查看差异，只有 baseline_recheck 的 config_resolved 可用于配置销项。需要补采时必须先取得用户对具体单台设备的明确授权。"
