# 变更记录

## v0.6.1（2026-12-25）

- 升级到 [go-netdisco v0.3.1](https://github.com/gatework/go-netdisco/releases/tag/v0.3.1)，修复共享登录取消后的凭据更新和隐式登录失败时的写入状态判断。
- 保留工具 ID，拒绝可能悄然扩大设备查询范围的条件。校验整页的设备身份和数量、指定 VLAN、活跃状态及队列所属设备。详见[迁移说明](docs/migration.md)。
- 终端定位跳过明确失活的观测。终端搜索在现有授权范围内补齐厂商名称。个人 stdio 对越权查询返回 `permission_denied`。
- 复核时若补充读取暂不可用，保留原回执，标记 `correlation=unavailable`。令牌交付前重新核对权限，CLI 检查输出目录与目标文件身份。

## v0.6.0（2026-12-25）

- 升级到 [go-netdisco v0.3.0](https://github.com/gatework/go-netdisco/releases/tag/v0.3.0)，直接使用 SDK 的资源归属校验、用户权限校验和可空 VRF。

- 沿用设备搜索工具 ID。拒绝 `q` 与显式条件混用，以及 IP 与其他条件同时使用并指定 `matchall=false`。参阅[查询迁移示例](docs/migration.md#设备查询迁移)。
- 超出扫描预算时明确返回 `scan_budget`。结果截断后仍校验设备和端口归属。仅完整的 404 响应可判定为未找到。
- 拦截不完整的认证失败响应，防止重复删除。管理审批记录使用版本 1，签发时绑定有效 ACL。确认结果和删除数量在调用方断开后仍可核对。
- 本机令牌先写私有临时文件，再原子创建目标。管理套接字发送失败时另记 `delivery_failed`。
- 对接 Netdisco 2.117002 的 71 项读取，覆盖 34 条默认报表路由和 SSID 两种返回结构。保留现有查询及发现流程，个人 stdio 扩展到 46 个受设备范围约束的普通查询。
- 为管理读取、采集、导入、字段写入、条件删除和服务账号令牌增加八项独立权限。令牌签发由本地管理套接字一次性交付。
- 对照[操作矩阵](docs/netdisco-coverage.md)校验工具与授权，增加 Docker 双租户、角色变更、真实 stdio 和本地密钥交付测试。升级和回退步骤见[迁移说明](docs/migration.md)。
