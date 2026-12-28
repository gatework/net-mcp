# 托管访问契约逐项审查

## Fabric 固定证据与原子操作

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
