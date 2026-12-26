package server

const bamRouting = " 查询 BAM 地址登记时，把 IPv4 或 MAC 传给 bam_ip。按观测时间、服务和配置 ID 报告登记范围。带观测时间的空地址列表表示该次查询确认无记录。缺少采集时说明证据缺口，用户要求刷新且服务授权时再调用 bam_ip_refresh。域名用 bam_dns_lookup，按视图报告。遇到部分结果，列明已取得及未查全的范围。"

var bamWorkflows = []workflowPrompt{
	{"bam_address", "查询 IP 或 MAC 登记", "target", "待查的 IPv4 或 MAC 地址", "将地址作为 target 调用 bam_ip，逐项列出观测时间、BAM 服务、配置 ID 和地址分配状态。若已采集且 addresses 为空，报告该次查询确认无分配记录。若原因为 not_collected，说明缺少登记。用户要求获取当前状态且已获刷新授权时，再用同一 target 调用 bam_ip_refresh。"},
	{"bam_dns", "核对域名在各视图的记录与转发", "domain", "域名及待核查的视图或区域", "将域名作为 target 调用 bam_dns_lookup，需要逐视图明细时传 detail。核对指定视图的区域或转发时，将域名作为 domain 传给 bam_dns_zone_get 或 bam_dns-forward_get。报告各视图名称和 ID、记录、转发来源及观测时间。结果只覆盖部分视图或分页时，列出已知结果和缺项。用户要求刷新且已获授权时，按原查询范围调用对应刷新工具。"},
	{"bam_dhcp", "检查 DHCP 地址池与预留", "network", "网段 CIDR 或预留地址", "将网段 CIDR 作为 network 传给 bam_dhcp-pool、bam_dhcp_range_list 和 bam_dhcp_reservation_list，分别核对地址池、范围和预留。给定具体地址时将其作为 ip 传给 bam_dhcp_reservation_get。标明数据的观测时间和配置 ID。缺少快照时记录需要补采的查询范围。修改地址池时将网段作为 cidr 传给 bam_dhcp-pool_update，获取人工 CLI 用法。"},
	{"bam_bdds", "核对 BDDS 服务器", "server", "待核对的服务器名称、地址或接口 ID", "用 bam_bdds 列出当前配置所登记的 BDDS，按名称、地址和接口 ID 核对目标，记录查询的 BAM 服务、配置 ID 和观测时间。用户要求更新清单且已获刷新授权时用 bam_bdds_refresh。用户要求清除域名缓存时将域名数组作为 domains 传给 bam_dns-flush，获取人工命令和用法。"},
	{"bam_deployment", "从任务编号核查部署状态", "task", "部署任务编号或待人工交接的部署请求", "将任务编号作为 task 传给 bam_deploy_status，在报告中保留任务编号、观测时间和当前状态。需获取新状态且已获刷新授权时用 bam_deploy_status_refresh。若任务尚未完成或结果未确认，说明仍待回读。提交新部署时用 bam_deploy 的 service 指定 dns 或 dhcp，持续等待时用 bam_deploy_wait 的 task 指定任务。将返回的 CLI 用法交给操作者。"},
}
