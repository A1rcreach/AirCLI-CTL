# SQLite schema v1 与操作日志

位置 `<root>/.system/state/airctl.db`，root:root 0600，WAL，`foreign_keys=ON`，`busy_timeout=5000`。只有守护进程打开它（`admin install/rollback` 在守护进程停止时操作文件）。

```sql
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);           -- schema_version, instance_id
CREATE TABLE policy(key TEXT PRIMARY KEY, value TEXT NOT NULL);         -- admin_groups, admin_users (JSON)
CREATE TABLE services(
  name TEXT PRIMARY KEY, kind TEXT NOT NULL, origin TEXT NOT NULL,      -- managed|adopted|registered
  unit TEXT NOT NULL DEFAULT '', spec TEXT NOT NULL,                    -- spec JSON（含 desired，见下）
  revision INTEGER NOT NULL, state TEXT NOT NULL,                       -- prepared|installed|removed
  unit_digest TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE approvals(
  service TEXT NOT NULL, kind TEXT NOT NULL,                            -- run_as|sandbox
  spec_digest TEXT NOT NULL, user TEXT NOT NULL DEFAULT '', grp TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL, approved_by_uid INTEGER NOT NULL, approved_by TEXT NOT NULL,
  created_at INTEGER NOT NULL, PRIMARY KEY(service, kind));
CREATE TABLE unit_backups(service TEXT PRIMARY KEY, unit TEXT NOT NULL, sha256 TEXT NOT NULL,
  path TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE groups(name TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
CREATE TABLE users(name TEXT PRIMARY KEY, kind TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE ssh_keys(user TEXT NOT NULL, fingerprint TEXT NOT NULL, name TEXT NOT NULL,
  public_key TEXT NOT NULL, status TEXT NOT NULL, added_by TEXT NOT NULL,  -- active|disabled|revoked ; added_by = 操作者用户名
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(user, fingerprint));
CREATE TABLE operations(
  id TEXT PRIMARY KEY, type TEXT NOT NULL, subject TEXT NOT NULL,
  state TEXT NOT NULL, plan TEXT NOT NULL, undo TEXT NOT NULL DEFAULT '{}',
  principal_uid INTEGER NOT NULL, error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE audit(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, uid INTEGER NOT NULL, pid INTEGER NOT NULL,
  user TEXT NOT NULL, op TEXT NOT NULL, request_sha256 TEXT NOT NULL, decision TEXT NOT NULL,
  reason TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT NOT NULL, op_id TEXT NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE events(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL,
  subject TEXT NOT NULL, data TEXT NOT NULL);
```

spec JSON 里的期望状态（没有旧的顶层 `ports` 字段，也没有 spec 版本号）：

```json
"desired": {"state": "running", "enabled": true, "ports": [8080], "depends_on": [], "policy": "report"}
```

`desired` 不参与 `spec_digest`（批准不因改期望状态失效）。reconcile 计划只在内存里，不入库；每次修正是 `operations` 里一条 `type='reconcile.apply'`，并在审计里多一条 `op='reconcile.correct'`。

## 审计链

`hash = sha256(prev_hash || canonical_json(记录除 hash 外的字段))`，创世 `prev_hash` 为 64 个 0。`audit.verify` 从头重算。守护进程启动时、之后每小时、以及 `audit.anchor` 时，把 `{seq, hash}` 以 `MESSAGE_ID=airctl-audit-anchor`、`AIRCTL_AUDIT_SEQ`、`AIRCTL_AUDIT_HASH` 字段写入 journald（原生协议 `/run/systemd/journal/socket`）。

## 操作日志（journal）状态机

```
planned ──▶ prepared ──▶ applied ──▶ committed
   │            │            │
   └────────────┴────────────┴──▶ rolled_back
```

- `planned`：意图与计划入库（同一事务里预占对象，防并发）。
- `prepared`：外部副作用的"撤销材料"已就位（旧 unit 原文、旧 authorized_keys、旧 drop-in 存进 `state/backups/<op_id>/`，`undo` 记路径与 sha256）。
- `applied`：外部副作用已执行。
- `committed`：live 已核对，库内对象（services/ssh_keys/…）与 `committed` 在**同一事务**提交。
- 守护进程启动时扫描非终态的操作，交给该操作类型的 Recoverer：
  - `planned`：没有副作用 → `rolled_back`；
  - `prepared` / `applied`：核对 live；live 已等于目标 → 补提交；否则按 `undo` 还原 → `rolled_back`。
- 每个写用例必须注册 Recoverer；架构测试检查"写操作表 = Recoverer 表"。
