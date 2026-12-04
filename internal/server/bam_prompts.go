package server

const bamRouting = " 查询 BAM 地址登记时，把 IPv4 或 MAC 传给 bam_ip。按观测时间、服务和配置 ID 报告登记范围。带观测时间的空地址列表表示该次查询确认无记录。缺少采集时说明证据缺口，用户要求刷新且服务授权时再调用 bam_ip_refresh。域名用 bam_dns_lookup，按视图报告。遇到部分结果，列明已取得及未查全的范围。"

var bamWorkflows = []workflowPrompt{
	{"bam_address", "查询 IP 或 MAC 登记", "target", "待查的 IPv4 或 MAC 地址", "将地址作为 target 调用 bam_ip，逐项列出观测时间、BAM 服务、配置 ID 和地址分配状态。若已采集且 addresses 为空，报告该次查询确认无分配记录。若原因为 not_collected，说明缺少登记。用户要求获取当前状态且具备 collect 授权时，再用同一 target 调用 bam_ip_refresh。"},
	{"bam_dns", "核对域名在各视图的记录与转发", "domain", "域名及待核查的视图或区域", "用 bam_dns_lookup 查询域名，需要逐视图明细时传 detail。核对指定视图的区域或转发时用 bam_dns_zone_get 或 bam_dns_forward_get。报告各视图名称和 ID、记录、转发来源及观测时间。结果只覆盖部分视图或分页时，列出已知结果和缺项。需要刷新时，在 collect 授权下对同一范围调用对应刷新工具。"},
	{"bam_dhcp", "检查 DHCP 地址池与预留", "network", "网段 CIDR 或预留地址", "网段查询先将 CIDR 传给 bam_dhcp-pool_show 的 network。用 bam_dhcp_range_list 核对范围，bam_dhcp_reservation_list 核对网段内预留。给定具体 IP 时用 bam_dhcp_reservation_get。标明数据的观测时间和配置 ID。缺少快照时记录需要补采的查询范围。修改地址池时用 bam_dhcp-pool_update 获取人工 CLI 用法。"},
	{"bam_bdds", "核对 BDDS 服务器", "server", "待核对的服务器名称、地址或接口 ID", "用 bam_bdds 列出当前配置所登记的 BDDS，按名称、地址和接口 ID 核对目标，记录查询的 BAM 服务、配置 ID 和观测时间。用户要求更新清单且有 collect 授权时用 bam_bdds_refresh。用户要求清除域名缓存时用 bam_dns_cache_flush 获取人工命令和用法。"},
	{"bam_deployment", "从任务编号核查部署状态", "task", "部署任务编号或待人工交接的部署请求", "已有任务编号时调用 bam_deploy_status，在报告中保留任务编号、观测时间和当前状态。需获取新状态且有 collect 授权时用 bam_deploy_status_refresh。若任务尚未完成或结果未确认，说明仍待回读。提交新部署或持续等待分别用 bam_deploy_submit、bam_deploy_wait 取得 CLI 用法，交给操作者执行。"},
}
