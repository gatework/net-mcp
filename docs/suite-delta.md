# 托管访问契约逐项审查

正式基准 net-mcp v0.18.0 与已合并的 main 相同，均为 `54cf678b40`。两份常规目录均有 456 项，权限和作用域一致，没有新增或撤销。下表对照每项的输入、输出、效果和路由联合指纹。Baseline 原子目录单独审查，共 12 项，与集成提交逐项一致。常规目录和原子目录可能存在同名操作，请根据实际会话读取对应的输入和结果声明。

## 相对 v0.18.0 修改 10 项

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

## 本地与个人 stdio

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
