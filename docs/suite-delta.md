# 托管访问契约逐项审查

## v0.32.0 无线工单、基线验收与诊断检索

| 目录 | v0.31.0 | v0.32.0 | 既有指纹变化数 |
|---|---:|---:|---:|
| 托管访问声明 | 538 | 538 | 11 |
| Baseline AI 托管 | 20 | 20 | 1 |
| CLI | 552 | 552 | 12 |
| 默认 stdio | 301 | 301 | 6 |
| 完整 stdio | 306 | 306 | 6 |
| Baseline AI stdio | 4 | 4 | 0 |

既有操作的权限与作用域保持不变。下表列出两份托管声明中发生变化的全部操作，指纹取前 12 位。个人 stdio 目录按无额外授权统计。升级后请重新发现当前授权范围内的工具。

| 操作 | 旧托管指纹 | 新托管指纹 | 权限 | 范围 |
|---|---|---|---|---|
| `baseline.finding.repair_preview` | `2df789c98a5f` | `6a761991c1d6` | `sensitive_read` | `environment` |
| `baseline.standard.preview` | `f9e058e81efc` | `47feac1afbf4` | `sensitive_read` | `environment` |
| `baseline.standard.save` | `106ecc7dad38` | `12d7bc64ccd1` | `plan+save+sensitive_read` | `environment` |
| `baseline.status` | `bfffe83fbb53` | `897131ea39f9` | `sensitive_read` | `environment` |
| `netops.diagnose` | `bd688a2a7765` | `f4d23f7f99c3` | `read` | `diagnostic_sources` |
| `netops.diagnose.endpoint` | `507c205837c4` | `8761da4fcfd1` | `read` | `diagnostic_sources` |
| `netops.patrol` | `856e50b0ff11` | `43d0e0d98059` | `read` | `patrol_sources` |
| `wireless.assessment.list` | `6bd6b0cf38e4` | `70a29af3e5b6` | `read` | `device_filter` |
| `wireless.collection.resolve` | `421de2da4066` | `f1d67dd6f9b2` | `read` | `device_filter` |
| `wireless.patrol` | `b6ff1969590f` | `5a719ed44ffe` | `read` | `device_filter` |
| `wireless.redundancy` | `0559bb137ecf` | `69f5b4b6e961` | `read` | `device_filter` |
| `wireless.risk.compare` | `1c97a99a03fd` | `4f1270857af0` | `read` | `device_filter` |

### 基线验收

CLI 目录覆盖以下四项，托管访问声明涉及前三项，Baseline AI 托管声明涉及最后一项。

| 操作 | 变化 | 权限 |
|---|---|---|
| `baseline.status` | 待验原因、去重计数与人工验收字段 | sensitive_read |
| `baseline.standard.preview` | 标记是否核对过指定计划 | sensitive_read |
| `baseline.standard.save` | 回显计划复核标记 | plan+save+sensitive_read |
| `baseline.finding.repair_preview` | 增加全批动作汇总 | sensitive_read |

现场工单、验收和 NTP 运行回执仅限本机。详见[用户交互与确认](baseline-coverage.md)。

### 无线工单与事件复核

`netops.diagnose.endpoint` 继续负责第一跳诊断，使用已核准的数据源和原有时段参数。它和无线工单共享诊断范围，参数分别核对。

`netops.diagnose` 在结果 v2 增加 `symptom_assessment`，指定 `since` 时返回 `window`。只有同环境诊断来源与 `wireless.timeline` 读取授权齐备才暴露 `since` 和 `until`，执行时重新判断。账号仍需另有敏感读取授权。历史查询不建议现场补采。`window.presence` 区分单台与整轮未见，`supplemental_gaps` 标出辅助表缺证，`ap_echo` 使用去标识的同一 AP 保活计数差。在线会话、VLAN 和上联接口状态使用既有诊断来源，均不证明业务恢复。

诊断返回 `controller_coverage`，按当前清单或固定批次分别解释。紧凑目录的首次离线读取可显式请求 `resolve_collection`，只对同时具有选择操作和目标操作权限的目录标记可用。两个原生操作分别校验并审计，未改变设备过滤范围。原子操作仍须固定批次。

迁移时先看 `result_version`。`netops.diagnose`、`netops.patrol`、`wireless.patrol`、`wireless.redundancy` 与 `wireless.assessment.list` 使用 v2。其余五个业务模块的巡检保持 v1。`wireless.collection.resolve` 与 `wireless.risk.compare` 仍使用 v1，缺证时检查 `issues`、`evidence` 和 `next_actions`。

默认与完整 stdio 视图按无额外授权核对，均不含要求四项身份字段的 `netops.diagnose`。另用授权的 stdio、HTTP 与原生 CLI 对比固定批次。测试分别验证缺证不回退、账号唯一定位、VLAN 偏差和证据引用。详情见[无线工单验收](../testdata/wireless-duty/README.md)。

## v0.31.0 值班交接与终端诊断

| 目录 | v0.30.0 | v0.31.0 | 既有指纹变化数 |
|---|---:|---:|---:|
| 托管访问声明 | 530 | 538 | 11 |
| Baseline AI 托管 | 19 | 20 | 1 |
| CLI | 544 | 552 | 11 |
| 默认 stdio | 295 | 301 | 7 |
| 完整 stdio | 300 | 306 | 7 |
| Baseline AI stdio | 4 | 4 | 0 |

既有操作均保留，权限和作用域不变。表中指纹取托管声明的前 12 位。Baseline AI 复用相同的基线声明。个人 stdio 目录按无额外授权统计。

| 操作 | 旧托管指纹 | 新托管指纹 | 权限 | 范围 |
|---|---|---|---|---|
| `bam.patrol` | `2b7139335ec6` | `9ac1f13b3695` | `read` | `environment` |
| `bam.receipt` | `新增` | `67c41002edd9` | `operator_cli` | `environment` |
| `bam.review` | `新增` | `118a5e337656` | `read` | `environment` |
| `baseline.patrol` | `ab56ee531cbe` | `a32ceb620a66` | `sensitive_read` | `environment` |
| `baseline.review` | `新增` | `cc6c0a376f86` | `sensitive_read` | `environment` |
| `fabric.patrol` | `ee5ccf37d4de` | `16d444013f1d` | `read` | `device_filter` |
| `fabric.review` | `新增` | `5159b93141a4` | `read` | `device_filter` |
| `firemon.patrol` | `85791f9f9624` | `e6c0fd4acf87` | `read` | `environment` |
| `firemon.review` | `新增` | `416ec8d56d57` | `read` | `environment` |
| `netops.check` | `f32d308e2ae2` | `9b78d944a034` | `read` | `device_filter` |
| `netops.diagnose` | `654e0e927585` | `bd688a2a7765` | `read` | `diagnostic_sources` |
| `netops.diagnose.endpoint` | `新增` | `507c205837c4` | `read` | `diagnostic_sources` |
| `netops.path` | `c395a46c2551` | `498abcc20016` | `read` | `path_sources` |
| `netops.patrol` | `39f68691cdbd` | `856e50b0ff11` | `read` | `patrol_sources` |
| `netops.review` | `新增` | `2964fab908b0` | `read` | `patrol_sources` |
| `swtele.patrol` | `beb461bf9c3a` | `c2744690ab00` | `read` | `environment` |
| `swtele.review` | `0b7212ad7541` | `19f5c5cae65e` | `read` | `environment` |
| `wireless.patrol` | `85f2e1c06c37` | `b6ff1969590f` | `read` | `device_filter` |
| `wireless.review` | `新增` | `c6c8123147ae` | `read` | `device_filter` |

`netops.review` 只复核已授权来源。基线复核需要 `sensitive_read`。Fabric 和 Wireless 按设备授权过滤。`bam.receipt` 仅向人工 CLI 交接。原动作带有 `basis` 时，复核必须保留该依据、前后批次与对象键。条件改变时停止，不能删除依据后自动重试。

`netops.diagnose.endpoint` 需要 IP、MAC、主机名和接口描述字段授权。托管身份还需 NetOps、SWTele、Wireless、Fabric、Baseline 的完整读取权限。缺权时不显示该工具。接入或网关观测不能代替业务验证。升级后重新读取当前授权目录和结果定义，见[终端诊断及交接示例](../README.md)。

## v0.30.0 交换网络检修

| 目录 | v0.29.0 | v0.30.0 | 既有指纹变化数 |
|---|---:|---:|---:|
| 托管访问声明 | 530 | 530 | 1 |
| Baseline AI 托管 | 19 | 19 | 0 |
| CLI | 544 | 544 | 1 |
| 默认 stdio | 295 | 295 | 1 |
| 完整 stdio | 300 | 300 | 1 |
| Baseline AI stdio | 4 | 4 | 0 |

| 操作 | 旧托管指纹 | 新托管指纹 | 权限 | 范围 |
|---|---|---|---|---|
| `swtele.impact` | `9e1e5125bcc5` | `3b6e63a6b098` | `read` | `environment` |

本次没有新增或撤销操作，权限和作用域不变。检修时 `each-member=true` 需同时指定 `maintenance=true` 和聚合组 `port`。不传 `each-member` 时延续整组退出语义。遇到同名设备时使用 `candidates` 中的设备键和固定批次复核。对比实测变化时关注 `observed_changes`，推演结论不能证明业务恢复。

## v0.29.0 无线值班与数据复核

| 目录 | v0.28.0 | v0.29.0 | 既有指纹变化数 |
|---|---:|---:|---:|
| 托管访问声明 | 528 | 530 | 7 |
| Baseline AI 托管 | 19 | 19 | 1 |
| CLI | 542 | 544 | 7 |
| 默认 stdio | 293 | 295 | 6 |
| 完整 stdio | 298 | 300 | 6 |
| Baseline AI stdio | 4 | 4 | 0 |

新增两个只读查询 `wireless.coverage` 和 `wireless.redundancy`。均使用 `device_filter`，先按授权设备限定范围，再核对覆盖和主备计数。未撤销既有操作，原有权限和作用域保持不变。

托管访问指纹取前 12 位，完整值见 `internal/server/reviewed_access.json`。个人 stdio 目录均按无额外授权统计，因此不含 `baseline.patrol`。

| 操作 | 旧指纹 | 新指纹 | 权限 | 范围 |
|---|---|---|---|---|
| `bam.patrol` | `9412e01a2763` | `2b7139335ec6` | `read` | `environment` |
| `baseline.patrol` | `9eaf386b6a37` | `ab56ee531cbe` | `sensitive_read` | `environment` |
| `fabric.patrol` | `ce38f83e7753` | `ee5ccf37d4de` | `read` | `device_filter` |
| `firemon.patrol` | `146fc1a5498e` | `85791f9f9624` | `read` | `environment` |
| `netops.patrol` | `b3961f90b43e` | `39f68691cdbd` | `read` | `patrol_sources` |
| `swtele.patrol` | `b98501af79cf` | `beb461bf9c3a` | `read` | `environment` |
| `wireless.coverage` | `新增` | `75b9565bcd21` | `read` | `device_filter` |
| `wireless.patrol` | `40c531e9ab54` | `85f2e1c06c37` | `read` | `device_filter` |
| `wireless.redundancy` | `新增` | `0559bb137ecf` | `read` | `device_filter` |

Baseline AI 目录中的 `baseline_patrol` 保留结果页各字段和类型。需要完整契约时，在同一会话读取 `_meta["gatework.dev/output_schema"]` 指向的资源。既有读取权限不变。

巡检结果分别说明最近尝试、实际评估与历史清单。原始风险仍保留，不能用历史参考关闭风险。升级时请重新读取可见目录和结果契约。参见[无线查询说明](wireless-coverage.md)。

## v0.28.0 基线标准与设备整改

与主分支合入 #27 后的目录相比，本版依赖 Baseline v0.28.0、netops-cli v0.28.0 和 netops v2.16.0。本次未移除既有托管操作，既有权限与范围声明保持不变。全量托管目录和独立 Baseline AI 目录分别校验。个人 stdio 的数字按无附加授权统计。

| 目录 | 操作数（旧版 → 本版） | 已有操作的指纹变化数 |
|---|---|---|
| 托管 | 521 → 528 | 33 |
| Baseline AI 托管 | 13 → 19 | 10 |
| CLI | 529 → 542 | 42 |
| 默认 stdio | 293 → 293 | 8 |
| 完整 stdio | 298 → 298 | 7 |
| Baseline AI stdio | 4 → 4 | 2 |

- 基线总览、豁免、正式标准查询、建议、预览和策略影响试算要求 `sensitive_read`。保存标准候选还需 `plan` 和 `save`。三种需确认的请求只在本机表单逐次同意后办理。拒绝、缺少确认或通过无状态 HTTP 调用均不产生工件。
- 独立 Baseline AI 新增设备定位、证据来源、正式报告目录、风险对比、标准溯源和整组整改预览。均需要当前环境的 `sensitive_read`，不授予保存或执行能力。
- 客户端应重新读取完整目录和参数声明，按[基线操作指南](baseline-coverage.md)核对用户意图、报告和范围。新计划不能代替审批或设备执行回执。

### 托管目录新增项

| 操作 | 权限 | 作用域 |
|---|---|---|
| `baseline.policy.impact` | `sensitive_read` | `environment` |
| `baseline.standard.preview` | `sensitive_read` | `environment` |
| `baseline.standard.save` | `plan+save+sensitive_read` | `environment` |
| `baseline.standard.show` | `sensitive_read` | `environment` |
| `baseline.standard.suggest` | `sensitive_read` | `environment` |
| `baseline.status` | `sensitive_read` | `environment` |
| `baseline.waivers` | `sensitive_read` | `environment` |

### 独立 Baseline AI 新增项

| 操作 | 权限 | 作用域 |
|---|---|---|
| `baseline.device.resolve` | `sensitive_read` | `environment` |
| `baseline.finding.repair_preview` | `sensitive_read` | `environment` |
| `baseline.report.list` | `sensitive_read` | `environment` |
| `baseline.risk.compare` | `sensitive_read` | `environment` |
| `baseline.sources` | `sensitive_read` | `environment` |
| `baseline.standard.explain` | `sensitive_read` | `environment` |

## v0.27.0 Fabric 工作流与资源确认

相对 v0.26.0，CLI 操作从 525 增至 529，个人默认 stdio 目录从 291 增至 293，完整目录从 296 增至 298。两种个人目录各有 33 项既有操作的指纹变化。独立 Baseline AI 仍为 4 项。常规托管访问声明从 517 增至 521，61 项既有指纹更新，权限和作用域名称保持不变。

本次审查新增四项操作，无既有操作撤销。默认和完整个人 stdio 仅增加 `fabric.workflow` 与 `fabric.workflow.refresh.preview` 两项设备范围内的只读操作。受管补采 `fabric.workflow.refresh` 需要独立的采集授权、设备范围与预览摘要。`fabric.change.plan_preview` 需要环境级规划授权。脚本不得把资源预览成功作为保存回执。

既有资源保存同时核对意图版本和预览摘要。跨域路径升级至 v3。重新获取可见目录与 Schema 后再调用。任务引用按身份、授权与环境限定有效期，不能用它替代地址原值或扩展设备范围。CLI 人工交接先打开计划审阅，设备写入继续使用独立审批流程。

详见[检索与复核](fabric-routing.md)。独立部署时按程序核对标签与 SHA256SUMS。整套联验要求共享库和操作指纹一致，旧版单独下载的工具不能直接作为新版套件的验证结果。

## Fabric 与六域日常巡检候选

沿用 v0.24.0 的无线选批、主备核对与单批风险汇总能力。相对 v0.24.0，增加六个模块和 NetOps 的 patrol 入口，以及 Fabric 端点、邻居、网关、路由查询与路由回执五项操作。既有 netops.compare 限定为有可比业务输出的模块。保留原有授权，另审查每个新增操作的权限、范围和输入指纹。普通个人目录不会因此获得基线敏感数据或受限字段。授权总览仅代表可读范围，不披露未授权模块名称或数量。仅有设备范围的身份不能读取全域调度回执。

## v0.23.0 集成差异

与 v0.21.0 之后已合入 Fabric 操作和 macOS 分组测试的 main 相比，CLI 声明由 492 增至 496，默认 stdio 由 266 增至 267，完整 stdio 由 271 增至 272。以上按无附加授权的个人身份计数，独立 Baseline AI 仍为 4 项，获得对应许可后的托管目录仍为 12 项。常规托管访问声明由 484 增至 488，45 项既有指纹变化，保留原操作 ID、权限名和作用域名。下表记录受影响项。

- 新增三个只读汇总 `netops.settings.explain`、`netops.jobs.status`、`netops.schedule.sample.status`。按设备限权的身份不能读取跨模块汇总。限时工单只能由操作员在 CLI 发起。另增 `bam.host.status`，仅在已有环境敏感读取权限下核对本地执行回执。
- 个人 stdio 不再通过 `collect` 授权启动或管理长时监控。个人目录移除 `wireless.watch`、`netops.watch.status`、`netops.watch.cancel`。需要持续监控时，由运维人员使用 CLI 或另行授权的托管服务。NetOps 和 Firemon 补采执行前核对预览目标及范围。
- 端口、时钟和接入检查要求 NetOps、SWTele、Baseline 的整域 `sensitive_read`。上联检查只需 NetOps、SWTele 的整域 `sensitive_read`。相较前版，只有 SWTele 的普通只读授权不足以联查。按需交给有权限的人员，不能放宽设备范围。保留 `netops_port_check` 直连及其他巡检的紧凑分发。
- 个人目录保留上游按操作声明展示真实权限的行为。完整目录内 11 项 Baseline 操作包含此元数据，默认目录内有两项。调用前重新读取工具与资源。无线终端身份字段继续按实际权限投影。

| 操作 | 权限 / 作用域 | 原指纹前 12 位 | 本版指纹前 12 位 |
| --- | --- | --- | --- |
| `bam.host.status` | sensitive_read / environment | 新增 | `31c0290a895b` |
| `baseline.cache.status` | read / environment | `51ca5bfc7515` | `aa7795b15707` |
| `baseline.change.show_file` | sensitive_read / environment | `0cf7c72bbb0b` | `1c18dd7e5a9c` |
| `baseline.check` | sensitive_read / environment | `7f5188955c63` | `c4756e6528ab` |
| `baseline.check.collect` | collect / environment | `71a3e8a91cb6` | `7adc832a0547` |
| `baseline.check.live` | collect / environment | `52c1c9d3c91a` | `ebbd95ab996a` |
| `baseline.check.trial` | sensitive_read / environment | `6b8561008d50` | `75b22cfe020b` |
| `baseline.collect` | collect / environment | `00719322f76d` | `5816035a59d5` |
| `baseline.collect.preview` | read / environment | `269b3a4ce2c6` | `3030da915321` |
| `baseline.report` | sensitive_read / environment | `abdeeaf79d02` | `fcc62b2e3b3e` |
| `baseline.report.collect` | collect / environment | `47742730404c` | `d9a928fdf1b2` |
| `baseline.report.live` | collect / environment | `4944228ca07c` | `ecfdd2866539` |
| `firemon.change.cloud_review` | plan / environment | `93630c9be8d9` | `6c23f521faf1` |
| `firemon.change.cloud_rollback` | plan / environment | `afcae204aa1b` | `c12c375c43b2` |
| `firemon.change.show_file` | sensitive_read / environment | `06639eca06dd` | `ee033b97e4e4` |
| `firemon.search` | read / environment | `f384cdbce581` | `2cedda64debe` |
| `netops.backup.plan` | plan / environment | `5b6c19c43d2f` | `2a06126f7279` |
| `netops.change.plan` | plan / environment | `0389726b4d3f` | `b86680f62e52` |
| `netops.change.plan.collect` | collect+plan / environment | `5b4e0e978686` | `6975636b2822` |
| `netops.change.plan.live` | collect+plan / environment | `30ca6dc041c1` | `e18e1e3b8c82` |
| `netops.change.show` | sensitive_read / cross_module | `f3bd29f54dce` | `d90f62e2384b` |
| `netops.change.verify` | verify / receipt | `1af7bc3eff77` | `993fc5717264` |
| `netops.collect` | collect / environment | `fbecaff8d6c4` | `2ff049c2dd63` |
| `netops.compare` | sensitive_read / cross_module | `b9f30ade2bb2` | `c04a61d75175` |
| `netops.history.status` | read / cross_module | `05ddb52eb7c1` | `160aceb5dad7` |
| `netops.inventory.list` | read / device_filter | `adf2a2c05e87` | `6a9fe1737005` |
| `netops.inventory.list.live` | online_read / device_filter | `43e47c4e24be` | `04130ab4e7a4` |
| `netops.jobs.status` | read / cross_module | 新增 | `837b1a7593b5` |
| `netops.schedule.sample.status` | read / cross_module | 新增 | `c2989373c820` |
| `netops.settings.defaults` | sensitive_read / environment | `4ba4652f1c3c` | `54aa9849b335` |
| `netops.settings.explain` | read / cross_module | 新增 | `5e54b4a02b10` |
| `netops.settings.show` | sensitive_read / environment | `8ef4c0279c31` | `aed381cc0ffe` |
| `netops.topology.discover` | read / environment | `16416cc6b4a8` | `29d828a27bbf` |
| `netops.topology.discover.collect` | collect / environment | `c7cb01ab93a6` | `445ca1388404` |
| `netops.topology.discover.live` | collect / environment | `07ce9ac5c574` | `df6d31925469` |
| `swtele.collect` | collect / environment | `cb4cdd7cf0fd` | `96c9d9c6409f` |
| `swtele.collect.preview` | read / environment | `1a7467c9e5ca` | `5641fe31e697` |
| `swtele.trend` | read / environment | `5114aafd6012` | `edcef957b360` |
| `swtele.watch` | watch+collect / environment | `5aa8e4136172` | `02f36e943124` |
| `wireless.cache.refresh` | collect / environment | `3f0cee8917fd` | `b65d6c9fc500` |
| `wireless.cache.status` | read / environment | `781a45e8107e` | `c63493094181` |
| `wireless.collect` | collect / environment | `76629632b144` | `61fde9b026de` |
| `wireless.collect.preview` | read / environment | `1c3582646d19` | `dda932afa5c0` |
| `wireless.find` | read / environment | `f7cc4d60d32a` | `5f81e4e7b376` |
| `wireless.find.live` | online_read / inventory | `3f57357cd0b4` | `1f438c0e8d12` |
| `wireless.health.collect` | collect / environment | `fd2d63b4b5a1` | `ab8ed0460d06` |
| `wireless.status` | read / environment | `cbff33f77891` | `751bc7e962de` |
| `wireless.timeline` | read / environment | `db6878ff43b4` | `d0548ad1d6fc` |
| `wireless.watch` | watch+collect / environment | `999106d4c1a0` | `9cbf2bba1883` |

## Fabric 固定证据与原子操作（此前变更）

常规托管目录从 465 项增加到 484 项。新增的 17 项 Fabric 读取要求 `read/device_filter`，单机补采要求 `collect/device_filter`。跨域操作 `netops.fabric.compliance` 要求 `sensitive_read/device_filter` 及两侧历史设备授权。原有 14 个 Fabric 原子操作升级结果版本。托管批量补采须同时具备 `collect` 和 `collect_bulk`。个人 stdio 不开放批量采集。

CLI 目录共 492 项。无附加授权时，默认紧凑目录覆盖 266 项操作，包含 32 个可直接调用的 Fabric 工具。完整目录有 271 项，独立 baseline-ai 仍为 4 项。升级后请重新读取工具和输出契约，按[采集与复核说明](fabric-coverage.md)区分命令恢复与业务风险销项。

| 操作 | 权限 / 作用域 | 原指纹前 12 位 | 新指纹前 12 位 |
|---|---|---|---|
| `fabric.baseline.evaluate` | read / device_filter | 新增 | `ab1f067c8a4a` |
| `fabric.baseline.explain` | read / device_filter | 新增 | `c63704bca209` |
| `fabric.bgp.peer` | read / device_filter | 新增 | `1cdf438212cf` |
| `fabric.capacity.inspect` | read / device_filter | 新增 | `78ab2e2c2b4e` |
| `fabric.change.preview` | plan / device_filter | `6d5ebc1b4523` | `aa6e5fff1e7d` |
| `fabric.collection.quality` | read / device_filter | 新增 | `e5c7fb3f6e07` |
| `fabric.diagnose` | read / device_filter | `6c87fd38d67c` | `0a684dfae4ea` |
| `fabric.endpoint.attachments` | read / device_filter | `1cee66b89dcd` | `2e8d38538fb5` |
| `fabric.evidence.explain` | read / device_filter | `ebe733d6519c` | `896a0f5fb3fc` |
| `fabric.evidence.gaps` | read / device_filter | 新增 | `13e43ba7cfe5` |
| `fabric.evpn.route` | read / device_filter | `a2dc6b3e0e2e` | `79518de6bf88` |
| `fabric.fact.list` | read / device_filter | `0299f23ce43e` | `eb8782420dc4` |
| `fabric.intent.drift` | read / device_filter | 新增 | `2bada0d46800` |
| `fabric.interface.inspect` | read / device_filter | 新增 | `eb52d99c03b7` |
| `fabric.maintenance.assess` | read / device_filter | 新增 | `622743722739` |
| `fabric.model` | read / environment | `04c1bf7b7c82` | `bc40783ffdaf` |
| `fabric.nve.peer` | read / device_filter | `4ef12fb1760e` | `9c177fa42fd4` |
| `fabric.object.resolve` | read / device_filter | `f944ac721e91` | `b7c029b1f59a` |
| `fabric.ospf.neighbor` | read / device_filter | 新增 | `bd1dd90f7366` |
| `fabric.path.trace` | read / device_filter | 新增 | `4bb9d528d460` |
| `fabric.portchannel.inspect` | read / device_filter | 新增 | `7ef83fb41826` |
| `fabric.reference.list` | read / device_filter | 新增 | `59d60033e630` |
| `fabric.refresh.one` | collect / device_filter | 新增 | `64d26ce2ec45` |
| `fabric.region.evaluate` | read / device_filter | 新增 | `0b49ca9fdbfa` |
| `fabric.relation.list` | read / device_filter | `30e7dacf4d5c` | `cb06b234a405` |
| `fabric.retry.review` | read / device_filter | 新增 | `9aeff5f48e4e` |
| `fabric.risk.compare` | read / device_filter | `1fc25c99772c` | `c2c359bc7ed3` |
| `fabric.risk.evaluate` | read / device_filter | `8de051496276` | `5371aac70f1e` |
| `fabric.risk.explain` | read / device_filter | 新增 | `7d4565ae140b` |
| `fabric.risk.list` | read / device_filter | `071a348b58da` | `37489f89c6dc` |
| `fabric.risk.recheck` | read / device_filter | 新增 | `b866780c5e80` |
| `fabric.segment.inspect` | read / device_filter | `f1f1a8bb5b0e` | `589caab09dc6` |
| `fabric.vpc.inspect` | read / device_filter | `d7d384f8f217` | `a15a4882f0f6` |
| `netops.compare` | sensitive_read / cross_module | `71560ff671ce` | `b9f30ade2bb2` |
| `netops.fabric.compliance` | sensitive_read / device_filter | 新增 | `2645fa19f8c4` |

## 从 v0.20.0 升级到 v0.21.0

常规目录的托管访问声明从 461 项增至 465 项，保留全部已有操作的权限和作用域。四项新检查只读取本地证据，均需 NetOps 完整范围的 `sensitive_read` 和 SWTele 完整范围的 `read`。除上联检查外，另需 Baseline 完整范围的 `sensitive_read`。Baseline 原子目录仍有 12 项操作。两种目录的 `baseline.model` 指纹分别更新，切换后请重新获取工具声明。

| 目录 | 操作 | 权限 / 作用域 | v0.20.0 指纹前 12 位 | v0.21.0 指纹前 12 位 |
|---|---|---|---|---|
| 常规 | `netops.access.check` | sensitive_read / port_sources | 新增 | `21957e4a9e78` |
| 常规 | `netops.clock.check` | sensitive_read / port_sources | 新增 | `9b1e237b9642` |
| 常规 | `netops.port.check` | sensitive_read / port_sources | 新增 | `604a07741577` |
| 常规 | `netops.uplink.check` | sensitive_read / uplink_sources | 新增 | `b8f282b06ebb` |
| 常规 | `baseline.model` | sensitive_read / environment | `6f94c3f9acd8` | `c81c4feed53f` |
| Baseline 原子 | `baseline.model` | sensitive_read / environment | `34f45ad7bedb` | `bae7f5cca7dc` |

CLI 目录从 469 项增至 473 项。个人 stdio 需显式授权 `sensitive_read` 才能发现四项新检查。无附加授权时，默认与 compact 仍通过 19 个工具访问 249 个操作，full 仍提供 254 个操作，baseline-ai 仍提供 4 个操作。

旧版 Baseline 操作现显式标注权限和范围。默认与 compact 的 `baseline.capabilities` 和 `baseline.change.apply` 指纹同步更新。full 的 11 个可见 Baseline 操作也更新了指纹。

## 从 v0.19.0 升级到 v0.20.0

托管访问声明由 456 项增至 461 项。新增 5 项固定批次读取，原有 10 项更新了契约指纹。既有操作的权限和作用域保持不变，没有撤销操作。工具在实际会话中是否可见仍由当前授权决定。

| 操作 | 权限 / 作用域 | v0.19.0 指纹前 12 位 | v0.20.0 指纹前 12 位 |
|---|---|---|---|
| `wireless.ap.check` | read / device_filter | 新增 | `97a1eaa5a2ab` |
| `wireless.config.aps` | read / device_filter | 新增 | `c466aaa82a8c` |
| `wireless.config.services` | read / device_filter | 新增 | `44bf20b13210` |
| `wireless.radio.check` | read / device_filter | 新增 | `24935bd0cb0d` |
| `wireless.service.check` | read / device_filter | 新增 | `18314f2f33be` |
| `wireless.ap` | read / environment | `99f22e09f72a` | `2145597232b0` |
| `wireless.ap.live` | online_read / inventory | `b20d4ceb0677` | `5ea371a6da83` |
| `wireless.bss.list` | read / device_filter | `1604019539e0` | `014c208a5f51` |
| `wireless.client` | read / environment | `6940e90f82aa` | `d078fe9e8194` |
| `wireless.client.live` | online_read / inventory | `7bbdfe239d81` | `065df7a8d9f2` |
| `wireless.find` | read / environment | `88b982c1abbf` | `f7cc4d60d32a` |
| `wireless.find.live` | online_read / inventory | `750523abd777` | `3f57357cd0b4` |
| `wireless.lookup` | read / environment | `65131bfaadc8` | `645ec980949b` |
| `wireless.lookup.live` | online_read / inventory | `fa697463592f` | `66bb57b8bffc` |
| `wireless.radio.list` | read / device_filter | `ed6ac555f4fc` | `57f3e7c76fe9` |

更新客户端的结构化输出校验与下一步操作白名单。固定批次使用 [Wireless 工具说明](wireless-coverage.md) 中的查询，按返回的证据和缺口决定是否继续。常规 CLI 目录共 469 项，默认和紧凑 stdio 目录 249 项，完整目录 254 项，Baseline 专用目录维持 4 项。各目录覆盖范围不同。

## v0.19.0 发布记录

正式基准 net-mcp v0.18.0 与已合并的 main 相同，均为 `54cf678b40`。两份常规目录均有 456 项，权限和作用域一致，没有新增或撤销。下表对照每项的输入、输出、效果和路由联合指纹。Baseline 原子目录单独审查，共 12 项，与集成提交逐项一致。常规目录和原子目录可能存在同名操作，请根据实际会话读取对应的输入和结果声明。

### 相对 v0.18.0 修改 10 项

| 操作 | 权限 / 作用域 | 原指纹前 12 位 | 候选指纹前 12 位 |
|---|---|---|---|
| `baseline.current` | read / environment | `e7d2495d54f9` | `f67fea941b76` |
| `fabric.current` | read / environment | `14b80ce9251c` | `6f2c7e365976` |
| `netops.check` | read / device_filter | `176066a59ecd` | `f32d308e2ae2` |
| `netops.diagnose` | read / diagnostic_sources | `5195635fb0df` | `654e0e927585` |
| `netops.history.status` | read / cross_module | `c0caef71b84e` | `05ddb52eb7c1` |
| `netops.settings.defaults` | sensitive_read / environment | `2a7e56374b1a` | `4ba4652f1c3c` |
| `netops.settings.show` | sensitive_read / environment | `9ad4e036176f` | `8ef4c0279c31` |
| `swtele.collect.preview` | read / environment | `bbdb0a03e891` | `1a7467c9e5ca` |
| `swtele.current` | read / environment | `19ddb46a29d8` | `41fa69643cde` |
| `wireless.current` | read / environment | `54067df5c548` | `0a2aedd481d8` |

### 本地与个人 stdio

CLI 提供 464 个操作声明。无附加授权时，默认和 compact 分别通过 19 个工具访问相同的 244 个操作。full 为旧版目录，提供 249 个授权操作。baseline-ai 单独提供 4 项，增加 sensitive_read 后共 11 项，再授予 collect 后共 12 项。套件锁独立记录每个无附加授权的视图，HTTP 目录按会话另查。

默认目录与 full 的差异全部属于 Baseline。其余域的授权投影和操作指纹逐项一致。保留 BAM 敏感读取和 Fabric 字段访问限制，`fabric.object.resolve` 仅接受当前授权允许的字段。

- `baseline.cache.status` 仅 full 提供
- `baseline.checks` 仅 full 提供
- `baseline.collect.preview` 仅 full 提供
- `baseline.collections` 两种目录的指纹不同，切换后重新读取契约
- `baseline.coverage` 仅 full 提供
- `baseline.current` 两种目录的指纹不同，切换后重新读取契约
- `baseline.members` 两种目录的指纹不同，切换后重新读取契约
- `baseline.rules` 仅默认与 compact 提供
- `baseline.settings.import` 仅 full 提供
- `baseline.snapshot.list` 仅 full 提供

接入方读取 `gatework://capabilities/suite`，按每一项的 `tool` 选择直接工具或分发器。对分发器传入 `operation` 和 `arguments`。查看敏感信息或执行采集仍需相应权限。
