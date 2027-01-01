package server

const baselineRouting = " 查询遵循当前环境和授权设备范围。询问最新配置时，在 baseline_snapshot_list 传入 select 和 kind=configuration，再用 baseline_snapshot_show 比较同一范围每个成员的 observed_at。若要列出整批缺档成员，对选定 ID 再查一次完整详情。时间不全、持平或交错时列出候选。报告所用快照 ID，后续检查传同一 snapshot。显式指定 runtime 时按完整配置命令回放并列出缺证。明确检查项时直接用 baseline_check，未限定单台设备时使用所选环境的授权范围。覆盖率和缺证原因用 baseline_coverage，已有检查规则清单用 baseline_checks，临时策略用 baseline_check_trial。原报告的逐项销项用 baseline_recheck，原执行的设备回读用 baseline_change_verify。"

var baselineWorkflows = []workflowPrompt{
	{"baseline_evidence", "选择基线配置证据", "scope", "设备范围、快照 ID 或备份目录", "用 baseline_snapshot_list 和 baseline_snapshot_show 确定配置快照，核对环境、设备身份、视图、观测时间和缺档成员。明确指定运行快照时核对完整配置命令及回执。需导入备份时先用 baseline_cache_import_preview 查看设备和缺项。需要新采集时再按授权调用 baseline_collect。"},
	{"baseline_inspection", "日常合规巡检", "scope", "审计范围、专项或检查项", "用 baseline_checks 查专项及规则 ID，按相同快照调用 baseline_check 或 baseline_report。分别报告适用目标、未豁免违规、已豁免、不支持、不适用、停用及证据不足。不要为不支持、不适用、停用或豁免项重复采集。列出优先处理的设备和检查项，附脱敏配置行。后续需复验时保留原生 JSON 报告工件。"},
	{"baseline_diagnosis", "定位设备与接口偏离", "target", "设备、接口、规则或已有报告", "用 baseline_explain 核对指定设备的生效规则、参数及证据行。排查准入接口时指定设备、完整接口名或缩写，并核对端口角色和邻接证据。用 baseline_coverage 解释缺少的厂商能力。只有单端描述时，报告线索及待核查的对端。"},
	{"baseline_policy", "调查共识与试算候选策略", "request", "设备范围、共识阈值或候选策略工件", "先问清调整标准还是整改设备。用 baseline_standard_show 查看现行要求，baseline_standard_suggest 提取建议，baseline_standard_preview 按精确站点或设备试算。列明范围、前后变化、放宽和缺证。仅用户明确要求保存本轮试算后才用 baseline_standard_save 请求本机确认表单，不让用户抄写摘要。发布、回退和执行均交人工。用 baseline_survey 查看配置分布，并说明适用设备、已观测和未知的数量。需要策略草案时用 baseline_survey_draft。用 baseline_policy_impact 在同一快照比较候选策略工件与正式标准。标准放宽不能计作整改。用 baseline_check_trial 离线检查候选 YAML，报告试算用途、策略摘要和证据范围。正式巡检、销项与整改均使用环境策略。"},
	{"baseline_remediation", "整改设计与逐项复验", "reference", "原报告、目标工件、计划摘要或执行 ID", "用 baseline_capabilities 核对平台对该规则的脚本、执行和回读能力。已明确选择原报告问题并核对所有联动范围后，用 baseline_change_plan 请求生成计划，收到 requires_operator 时立即停止并引导人工复核。成功后传同一摘要给 baseline_change_show，逐阶段列出命令、依赖、回读和回退条件。核对 readiness 和 reasons。review_only 仅供审阅，当前无自动下发资格。请求人工执行时用 baseline_change_apply 取得本机命令，由操作者核对完整摘要和已批准的工单。对原报告按更新且独立核验的配置快照或新采集用 baseline_recheck 分别列出配置已修复、仍未关闭、对象缺失、不适用、已豁免、策略变化与证据不足。缓存复用或回退只供参考。配置已修复不代表业务已恢复，业务恢复另验。已有原执行回执且用户要求联机核实时，用 baseline_change_verify。"},
}

const (
	baselineAIRouting  = " 用 baseline_collections 和 baseline_members 核对已有批次和设备键，baseline_assess 离线巡检。沿用原来源和规则。用 baseline_gaps 单列缺证，不能由空列表推断合规。用 baseline_findings 按风险顺序列出问题。把同一来源、device_key 和 finding_id 交给 baseline_diagnose。用 baseline_compare 比较对象观测，只有 baseline_recheck 的 config_resolved 可用于配置销项，业务恢复另验。"
	baselineSources    = " 用 baseline_device_resolve 按设备名、资产 ID 或管理地址精确匹配设备键，重名请用户补充。用 baseline_sources 查看已有报告和配置，只有明确要求最近可信观测时才传 latest=true。未唯一确定时请用户选定，报告按 report_ref 固定。复验筛选同时传 device_key、report_ref 和 finding_id。"
	baselineShift      = " 用 baseline_report_list 查正式报告。仅明确要求最近两份且范围、顺序唯一才用 latest=true 的配对建议，其他情况请用户选定。用 baseline_risk_compare 指定 before_ref 和 after_ref，比对同一偏差，先查可比范围。observed_pass 不能销项。用 baseline_findings 按 group_by 分组，原报告与 group_ref 一起下钻。按展示顺序保留每项的报告、分组或问题引用。“展开第二项”沿用上次展示的第二项，不重新排序或猜测。无原列表或版本变化时请用户重新选择。动态评估沿用 assessment_ref，判定依据变化时重新评估。"
	baselineGovernance = " 先区分改标准和改设备。用 baseline_standard_explain 核实设备生效要求，用 baseline_finding_repair_preview 预览正式报告中的问题或关联组。续页沿用原始范围和 revision，列全关联项及阻塞原因。预览不签发计划，不下发。等待确认、询问影响或附条件的请求只做只读预览。目录中缺少的操作请交由获授权的统一目录或本机操作员处理。发布、回退、验收登记和执行交给人工。"
	baselineOverview   = " 全网问题、近期整改用 baseline_status。查询待验传 pending=true，区分登记数、去重设备数和明细行数。按序号下钻沿用上次 priority 行的 group_ref 和 next_actions，不自行更换证据。系统已核验与人工验收分列，外部工单由人工关闭。"
	baselineStandards  = " 用 baseline_standard_show 看现行要求，baseline_standard_suggest 查现网共识，baseline_standard_preview 限定单个站点或设备试算，列明范围、放宽和缺证。"
	baselineSave       = " 仅用户明确确认保存本轮试算才请求 baseline_standard_save，保留同一试算摘要。"
	baselinePlan       = " 仅用户明确确认生成整改计划后用 baseline_change_plan，沿用 report_ref、完整 finding_ids 和 scope_sha256，缺项先重新预览。"
	baselineConsent    = " 确认由本机表单完成，不让用户抄写摘要。收到 requires_operator 表示尚未保存，交回本机复核，拒绝或取消后停止。"
	baselineProof      = " 先核对原报告、设备和问题，标识不足时请用户补充。用 baseline_recheck 指定原报告、device_key、finding_id 和更晚的独立 snapshot_id 或 collection_id。只有 config_resolved 表示配置销项，业务恢复另验。"
)
