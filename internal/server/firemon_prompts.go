package server

const firemonRouting = " 防火墙访问排障先用 firemon_search，默认严格核查。仅在用户要求带前提推断时传 strict=false，报告 evaluation_mode、逐跳证据和未决项；CSV 设计及审批包导出用 firemon_search_plan。审阅已有方案用 firemon_change_show，复核整张工单用 firemon_order_verify，设备下发后的回读用 firemon_change_verify。引用环境工件目录内的相对路径。保留证据对应的快照、判定前提和待核实项；收到 requires_operator 时向用户转交 CLI 命令。"

var firemonWorkflows = []workflowPrompt{
	{"firemon_evidence", "准备配置证据", "source", "设备选择条件、快照或备份的工件引用", "先用 firemon_cache_status 查看覆盖情况，或用 firemon_snapshot_show 核对指定快照；用 firemon_parse 检查配置指纹和解析缺项。证据不足时说明缺少的成员、数据和采集时刻，再按授权使用 firemon_collect。"},
	{"firemon_access", "核查访问与 NAT 路径", "traffic", "源、目的、服务和已知设备范围", "用 firemon_search 严格核查给定流量，说明 evaluation_mode。仅显式请求推断时设置 strict=false 并列出 premises。缺少源、目的或服务时先询问。涉及地址转换时用 firemon_nat；区域待确定时用 firemon_zones_suggest。逐跳列出命中策略、转换前后流量和证据，保留未决的匹配条件。"},
	{"firemon_change", "设计、审阅和交接变更", "request", "访问申请、CSV 工单、封堵目标或已有方案摘要", "CSV 工单或多跳访问设计用 firemon_search_plan，单设备设计用 firemon_change_plan，封堵用 firemon_block。已有方案用 firemon_change_show 核对目标、基线、变更范围及摘要。请求下发时调用 firemon_change_apply 获取人工命令；取得执行回执后才用 firemon_change_verify 回读。"},
	{"firemon_order", "复核整张工单", "file", "共享目录内 .order 或 .cloudplan 工件的相对路径", "用 firemon_order_verify 读取原工单及其同目录的关联工件。按申请逐项核对依赖顺序、审批范围、各设备回执和回读证据。明确指出尚缺的回执或快照。"},
	{"firemon_audit", "审计与策略收敛", "scope", "目标设备、集群、快照或待复核的发现", "用 firemon_health 和 firemon_audit 定位问题，用 firemon_converge 核对具体发现。涉及零命中时用 firemon_hits_show 检查每个预期物理成员和观察窗口。需要方案时用 firemon_converge_plan；列出证据不足的发现。"},
	{"firemon_migration", "设计跨厂商迁移", "request", "源配置、目标厂商和已核对的映射工件", "先用 firemon_parse 核对源配置，用 firemon_migrate_template 生成映射模板，再用 firemon_migrate 按已审映射生成迁移草案。交付命令、报告工件引用、回读指纹及仍需管理员复核的差异。"},
}
