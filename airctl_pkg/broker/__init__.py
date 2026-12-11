"""特权 broker：AirCLI 唯一的 root 边界。

    调用方进程 ──connect──▶ /run/airctl/broker.sock ──(systemd Accept=yes)──▶ airctl _broker（root，每连接一个）
        │  SO_PEERCRED = 调用方真实 uid
        └─ sudo -C 4 -u ops airctl …（fd 3 = 同一条已认证连接）

模块（依赖只朝下）：

- protocol  线协议（client/server 共用）
- identity  SO_PEERCRED → Caller
- schema    每个 action 的精确字段与类型
- policy    角色（admin/self/anyone）与每个 action 的规则，默认拒绝
- state     root 独占状态（策略、批准记录、托管组、备份记录）
- audit     broker 审计链（root 独占，调用方取自内核）
- safefs    fd 安全文件系统原语
- privdrop  降成目标用户执行（家目录 I/O）
- accounts  shadow 查询（替代 Python 3.13 移除的 spwd）
- actions/  handler；systemd_actions 是 root 侧 systemd 适配器
- server    认证 → schema → 授权 → 审计 → 分发
- client    L1 唯一的特权请求入口 request(ctx, action, payload)
"""
