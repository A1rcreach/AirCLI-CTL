# SQLite schema 与操作日志

两个数据库各自归属独立进程，互不跨进程访问：主机代理的 `airctl.db`（机器侧事实与操作日志）与控制服务的 `ctl.db`（账号、策略、SSO、JIT、多节点、通知、设置与授权审计）。两者均启用 WAL 模式、`foreign_keys=ON`、`recursive_triggers=ON` 与 `busy_timeout=5000`；首次初始化按下方 DDL 建表，并在控制面写入内置角色 `admin`、`member`；打开时由 `sqlmigrate.Require` 核对 `PRAGMA user_version` 均为 stamp `1`，并比对当前 `sqlite_master` 用户对象，戳不符或结构漂移即拒绝；开发阶段不做自动迁移。从早期部署重建见 `docs/operations/manual-migration.md`。下面两段 DDL 由适配层的常量生成（`TestSchemaDocMatchesDDL` 校验）。

## 主机代理库 `airctl.db`

位置 `<root>/.airctl/data/host/airctl.db`，root:root 0600，只有主机代理打开。DDL 在 `internal/adapter/sqlite/sqlite.go`。`owned` 是主机代理写过的机器对象台账：`plan.apply` 在操作提交的同一事务里记下写入内容与期望摘要（删掉的对象同时删行），后台扫描把机器上的实际内容与摘要比较，偏差写进 `drift`（`modified`/`missing`，`since` 为首次发现时间）；经内部通道只读操作 `state.owned` 给控制服务，要不要纠正由控制服务决定。含密的对象（`cred-file`、`cert-file`）只存摘要，`content` 为空：既不存明文也不存密文（规则在 `domain/machine.Kind.Secret`）。

<!-- schema:daemon:begin -->
```sql
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE services(
  name TEXT PRIMARY KEY,
  home TEXT NOT NULL DEFAULT '',
  grp TEXT NOT NULL DEFAULT '',
  origin TEXT NOT NULL CHECK(origin IN ('managed','adopted','registered')),
  runtime TEXT NOT NULL CHECK(runtime IN ('systemd','docker','kube')),
  ref TEXT NOT NULL,
  installed INTEGER NOT NULL DEFAULT 0,
  revision INTEGER NOT NULL,
  run_user TEXT NOT NULL DEFAULT '', run_group TEXT NOT NULL DEFAULT '',
  program TEXT NOT NULL DEFAULT '',
  monitor TEXT NOT NULL,
  dirs TEXT NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE fs_items(
  path TEXT PRIMARY KEY,
  root TEXT NOT NULL, grp TEXT NOT NULL DEFAULT '', name TEXT NOT NULL,
  category TEXT NOT NULL CHECK(category IN ('service','explained','unregistered','group','ignored')),
  rule TEXT NOT NULL DEFAULT '',
  services TEXT NOT NULL DEFAULT '[]',
  object TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  truncated INTEGER NOT NULL DEFAULT 0,
  uid INTEGER NOT NULL, gid INTEGER NOT NULL, mode INTEGER NOT NULL, is_dir INTEGER NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  gone_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE fs_scans(
  id INTEGER PRIMARY KEY,
  mode TEXT NOT NULL CHECK(mode IN ('full','incremental','scoped','check')),
  started_at INTEGER NOT NULL, finished_at INTEGER NOT NULL DEFAULT 0,
  complete INTEGER NOT NULL DEFAULT 0,
  entries INTEGER NOT NULL DEFAULT 0, findings INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '');
CREATE TABLE operations(id TEXT PRIMARY KEY, idem_key TEXT NOT NULL DEFAULT '', type TEXT NOT NULL, subject TEXT NOT NULL,
  state TEXT NOT NULL, plan TEXT NOT NULL, undo TEXT NOT NULL DEFAULT '[]',
  principal_uid INTEGER NOT NULL, error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX operations_state ON operations(state);
CREATE UNIQUE INDEX operations_idem_key ON operations(idem_key) WHERE idem_key <> '';
CREATE TABLE exec_log(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('intent','result')), uid INTEGER NOT NULL,
  pid INTEGER NOT NULL, account TEXT NOT NULL, op TEXT NOT NULL, target TEXT NOT NULL, request_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL, rule TEXT NOT NULL, reason_code TEXT NOT NULL, detail TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT NOT NULL,
  op_id TEXT NOT NULL, request_id TEXT NOT NULL, delegate TEXT NOT NULL, via TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX exec_log_request ON exec_log(request_id, phase);
CREATE INDEX exec_log_target ON exec_log(target, seq);
CREATE INDEX exec_log_ts ON exec_log(ts);
CREATE INDEX exec_log_op ON exec_log(op_id);
CREATE TABLE owned(path TEXT PRIMARY KEY, kind TEXT NOT NULL, service TEXT NOT NULL DEFAULT '',
  digest TEXT NOT NULL, content BLOB NOT NULL, drift TEXT NOT NULL DEFAULT '', since INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL);
CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, kind TEXT NOT NULL,
  subject TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE task_outcomes(task_id TEXT PRIMARY KEY, state TEXT NOT NULL, error TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL);
CREATE TABLE outbox(id TEXT PRIMARY KEY, topic TEXT NOT NULL, dedupe_key TEXT NOT NULL UNIQUE,
  payload TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','leased','sent','dead')),
  attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 10,
  next_attempt_at INTEGER NOT NULL DEFAULT 0, lease_token TEXT NOT NULL DEFAULT '',
  lease_until INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX outbox_due ON outbox(state, next_attempt_at, lease_until, created_at);
```
<!-- schema:daemon:end -->

`desired` 与 reconcile：
spec JSON 里的期望状态：

```json
"desired": {"state": "running", "enabled": true, "ports": [8080], "depends_on": [], "policy": "report"}
```

`desired` 不参与 `spec_digest`（批准不因改期望状态失效）。reconcile 计划只在内存里，不入库；每次修正是 `operations` 里一条 `type='reconcile.apply'`，并在审计里多一条 `op='reconcile.correct'`。

## 控制服务库 `ctl.db`

位置 `<root>/.airctl/data/control/ctl.db`（默认 `/aircreach/.airctl/data/control/ctl.db`），属主为控制服务账号、权限 `0600`，所在目录由 `admin install` 创建并作为控制服务 unit 唯一的 `ReadWritePaths`（`0700`），仅由控制服务打开。敏感凭据与业务 SSO 的 OIDC 签名私钥使用控制服务主密钥（systemd-creds 封存、`LoadCredentialEncrypted=ctl-master:<密文路径>` 交付）逐条 AES-256-GCM 加密后存储（如 `sso_oidc_keys.sealed`、`sso_keys.priv_sealed`、`node_hub.node_key_sealed`、`node_platform_keys.priv_sealed`），附加认证数据绑定表名、行主键与用途（`port.Binding`，其中 `sso_oidc_keys` 用途取算法列 `alg`，其余列为固定用途字面量）；会话、API 令牌、授权码与客户端密钥仅存储 SHA-256 摘要。`event_cursor` 记录控制服务读取主机代理发件箱的位置（经内部通道 `events.fetch` 长轮询取件）；`event_stream` 为合并后的事件流：主机代理的机器事件按原序号复制写入（`source='agent'`，`source_seq` 唯一，复制与游标推进在同一事务内完成以防重放重复），控制服务业务事件在业务提交后追加（`source='control'`）；`system.events` 与 `airctl events --follow` 均读取该表。DDL 定义于 `internal/control/adapter/sqlite/sqlite.go`。

<!-- schema:ctl:begin -->
```sql
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE identity_accounts(account TEXT PRIMARY KEY,
  host_user TEXT, host_uid INTEGER UNIQUE, disabled INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '',
  totp_secret BLOB, totp_pending BLOB, totp_last_step INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
  settings_revision INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  CHECK((host_user IS NULL) = (host_uid IS NULL)));
CREATE TABLE identity_groups(name TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE identity_group_members(
  group_name TEXT NOT NULL REFERENCES identity_groups(name) ON DELETE CASCADE,
  account TEXT NOT NULL REFERENCES identity_accounts(account) ON DELETE CASCADE,
  PRIMARY KEY(group_name, account));
CREATE TABLE identity_account_attrs(
  account TEXT NOT NULL REFERENCES identity_accounts(account) ON DELETE CASCADE,
  key TEXT NOT NULL, value TEXT NOT NULL,
  PRIMARY KEY(account, key));
CREATE TABLE identity_sessions(token_sha256 TEXT PRIMARY KEY, id TEXT NOT NULL UNIQUE, account TEXT NOT NULL,
  via TEXT NOT NULL, created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE INDEX identity_sessions_account ON identity_sessions(account);
CREATE TABLE identity_api_tokens(id TEXT PRIMARY KEY, token_sha256 TEXT NOT NULL UNIQUE,
  account TEXT NOT NULL REFERENCES identity_accounts(account) ON DELETE CASCADE,
  name TEXT NOT NULL, ops TEXT NOT NULL DEFAULT '[]', nodes TEXT NOT NULL DEFAULT '[]', services TEXT NOT NULL DEFAULT '[]',
  expires_at INTEGER NOT NULL DEFAULT 0, last_used_at INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE INDEX identity_api_tokens_account ON identity_api_tokens(account);
CREATE TABLE access_roles(name TEXT PRIMARY KEY, builtin INTEGER NOT NULL DEFAULT 0 CHECK(builtin IN (0,1)),
  note TEXT NOT NULL DEFAULT '', current_version INTEGER,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  CHECK((name = 'admin') = (current_version IS NULL)));
CREATE TABLE access_role_versions(
  role TEXT NOT NULL REFERENCES access_roles(name) ON DELETE CASCADE,
  version INTEGER NOT NULL CHECK(version > 0),
  rules TEXT NOT NULL,
  digest TEXT NOT NULL,
  source TEXT NOT NULL CHECK(source IN ('managed','edit','reset','rollback')),
  template_digest TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(role, version));
CREATE TRIGGER access_role_versions_immutable BEFORE UPDATE ON access_role_versions
  BEGIN SELECT RAISE(ABORT, 'role versions are immutable'); END;
CREATE TABLE access_grants(
  id TEXT PRIMARY KEY,
  account TEXT NOT NULL REFERENCES identity_accounts(account) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK(source IN ('role','direct','temporary')),
  role TEXT REFERENCES access_roles(name),
  rules TEXT NOT NULL DEFAULT '[]',
  not_before INTEGER NOT NULL DEFAULT 0,
  not_after INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  CHECK((source = 'role') = (role IS NOT NULL)),
  CHECK(source != 'temporary' OR not_after > 0));
CREATE UNIQUE INDEX access_grants_role ON access_grants(account, role) WHERE source = 'role';
CREATE INDEX access_grants_account ON access_grants(account);
INSERT INTO meta(key,value) VALUES('authz_revision','0');
CREATE TRIGGER authz_role_created AFTER INSERT ON access_roles
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_role_deleted AFTER DELETE ON access_roles
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_version_published AFTER INSERT ON access_role_versions
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_granted AFTER INSERT ON access_grants
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_revoked AFTER DELETE ON access_grants
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_account_changed AFTER UPDATE ON identity_accounts
  WHEN OLD.disabled IS NOT NEW.disabled OR OLD.host_user IS NOT NEW.host_user
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_account_deleted AFTER DELETE ON identity_accounts
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_group_deleted AFTER DELETE ON identity_groups
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_group_member_added AFTER INSERT ON identity_group_members
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_group_member_removed AFTER DELETE ON identity_group_members
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_account_attr_written AFTER INSERT ON identity_account_attrs
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_account_attr_changed AFTER UPDATE ON identity_account_attrs
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_account_attr_deleted AFTER DELETE ON identity_account_attrs
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TABLE services(
  id TEXT NOT NULL UNIQUE,
  name TEXT PRIMARY KEY,
  home TEXT NOT NULL DEFAULT '',
  grp TEXT NOT NULL DEFAULT '',
  origin TEXT NOT NULL CHECK(origin IN ('managed','adopted','registered')),
  auto INTEGER NOT NULL DEFAULT 0 CHECK(auto IN (0,1)),
  pinned INTEGER NOT NULL DEFAULT 0 CHECK(pinned IN (0,1)),
  runtime TEXT NOT NULL CHECK(runtime IN ('systemd','docker','kube')),
  spec TEXT NOT NULL,
  monitor TEXT NOT NULL DEFAULT '{}',
  revision INTEGER NOT NULL,
  installed INTEGER NOT NULL DEFAULT 0,
  artifact_digest TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE discovery_ignored(key TEXT PRIMARY KEY, by TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE discovery_seen(key TEXT PRIMARY KEY, first_seen INTEGER NOT NULL);
CREATE TABLE discovery_missing(service TEXT PRIMARY KEY, since INTEGER NOT NULL);
CREATE TABLE service_grants(
  service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('run_as','sandbox')),
  spec_digest TEXT NOT NULL,
  reason TEXT NOT NULL,
  granted_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(service, kind));
CREATE TABLE config_versions(
  domain TEXT NOT NULL CHECK(domain IN ('compose','systemd_unit','gateway')),
  target TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK(revision > 0),
  path TEXT NOT NULL DEFAULT '',
  text TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  source TEXT NOT NULL CHECK(source IN ('import','set','install','apply','rollback')),
  author TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  PRIMARY KEY(domain, target, revision));
CREATE INDEX config_versions_target_path ON config_versions(domain, target, path, revision DESC);
CREATE TABLE secrets(
  name TEXT PRIMARY KEY,
  current INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL, rotated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE secret_versions(
  name TEXT NOT NULL REFERENCES secrets(name) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('active','retiring','retired')),
  created_at INTEGER NOT NULL,
  PRIMARY KEY(name, version));
CREATE TABLE secret_bindings(
  secret TEXT NOT NULL,
  service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
  credential TEXT NOT NULL,
  delivered INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(service, credential));
CREATE TABLE secret_redeliveries(
  secret TEXT NOT NULL,
  service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(secret, service));
CREATE TABLE host_users(name TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('human','bot','system')), created_at INTEGER NOT NULL);
CREATE TABLE host_groups(name TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
CREATE TABLE sshkeys(host_user TEXT NOT NULL, fingerprint TEXT NOT NULL, name TEXT NOT NULL,
  public_key TEXT NOT NULL, status TEXT NOT NULL, added_by TEXT NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(host_user, fingerprint));
CREATE TABLE gateway_sites(name TEXT PRIMARY KEY, site TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE gateway_applied(id INTEGER PRIMARY KEY CHECK(id=1), sites TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE gateway_placed(name TEXT PRIMARY KEY, target TEXT NOT NULL, chain TEXT NOT NULL, key_fp TEXT NOT NULL, leaf_fp TEXT NOT NULL,
  prev_target TEXT NOT NULL, prev_chain TEXT NOT NULL, prev_key_fp TEXT NOT NULL, prev_leaf_fp TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE certs(name TEXT PRIMARY KEY, source TEXT NOT NULL CHECK(source IN ('import','acme')),
  domains TEXT NOT NULL, issuer TEXT NOT NULL, not_before INTEGER NOT NULL, not_after INTEGER NOT NULL,
  fingerprint TEXT NOT NULL, chain TEXT NOT NULL, notified_for INTEGER NOT NULL DEFAULT 0, renew_after INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL);
CREATE TABLE acme_accounts(directory TEXT PRIMARY KEY, kid TEXT NOT NULL, sealed BLOB NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE monitor_findings(
  id INTEGER PRIMARY KEY,
  key TEXT NOT NULL,
  kind TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','warning')),
  declared INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0,
  last_notified INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX monitor_findings_open ON monitor_findings(key) WHERE resolved_at = 0;
CREATE TABLE monitor_complete_scans(
  started_at INTEGER PRIMARY KEY);
CREATE TABLE monitor_scan_summaries(
  scan_id TEXT PRIMARY KEY,
  mode TEXT NOT NULL,
  complete INTEGER NOT NULL,
  started_at INTEGER NOT NULL,
  finding_count INTEGER NOT NULL,
  chunks INTEGER NOT NULL,
  resolve_before INTEGER NOT NULL DEFAULT 0);
CREATE TABLE monitor_scan_chunks(
  scan_id TEXT NOT NULL,
  idx INTEGER NOT NULL,
  total INTEGER NOT NULL,
  findings BLOB NOT NULL,
  PRIMARY KEY(scan_id, idx));
CREATE TABLE monitor_points(
  service_id TEXT NOT NULL,
  metric TEXT NOT NULL,
  at INTEGER NOT NULL,
  value REAL NOT NULL,
  PRIMARY KEY(service_id, metric, at)) WITHOUT ROWID;
CREATE TABLE access_template(role TEXT PRIMARY KEY CHECK(role='member'), digest TEXT NOT NULL, version INTEGER NOT NULL,
  added TEXT NOT NULL, dropped TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','dismissed','adopted')),
  decided_by TEXT NOT NULL DEFAULT '', decided_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE notifications(
  id INTEGER PRIMARY KEY,
  node_id TEXT NOT NULL DEFAULT '',
  topic TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','warning','error','critical')),
  subject TEXT NOT NULL,
  title TEXT NOT NULL, body TEXT NOT NULL, -- JSON {key, args}
  audience_kind TEXT NOT NULL CHECK(audience_kind IN ('admins','account','role')),
  audience TEXT NOT NULL DEFAULT '',
  dedupe_key TEXT NOT NULL DEFAULT '',
  count INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL, last_at INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX notifications_aud ON notifications(audience_kind, audience, id);
CREATE UNIQUE INDEX notifications_dedupe ON notifications(dedupe_key) WHERE dedupe_key <> '';
CREATE TABLE notification_events(event_key TEXT PRIMARY KEY,
  notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE);
CREATE TABLE notification_reads(
  notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
  account TEXT NOT NULL,
  read_at INTEGER NOT NULL,
  PRIMARY KEY(notification_id, account));
CREATE TABLE notify_channels(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK(kind IN ('webhook','slack','telegram','smtp')),
  enabled INTEGER NOT NULL DEFAULT 1,
  config_json TEXT NOT NULL,
  secret_sealed BLOB,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE notify_signals(
  id TEXT PRIMARY KEY,
  origin TEXT NOT NULL CHECK(origin IN ('local','spoke','system')),
  node_id TEXT NOT NULL DEFAULT '',
  topic TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','warning','error','critical')),
  state TEXT NOT NULL CHECK(state IN ('firing','resolved')),
  fingerprint TEXT NOT NULL DEFAULT '',
  dedupe_key TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  title_json TEXT NOT NULL,
  body_json TEXT NOT NULL,
  labels_json TEXT NOT NULL DEFAULT '{}',
  occurred_at INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0,
  repeat_count INTEGER NOT NULL DEFAULT 1,
  flap_count INTEGER NOT NULL DEFAULT 0,
  spoke_epoch TEXT NOT NULL DEFAULT '',
  first_fired_at INTEGER NOT NULL DEFAULT 0,
  last_resolved_at INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX notify_signals_fp ON notify_signals(fingerprint) WHERE fingerprint <> '';
CREATE INDEX notify_signals_active ON notify_signals(state, node_id);
CREATE TABLE notify_groups(
  group_key TEXT PRIMARY KEY,
  state TEXT NOT NULL CHECK(state IN ('pending','sent','resolved')),
  group_wait_until INTEGER NOT NULL DEFAULT 0,
  last_sent_at INTEGER NOT NULL DEFAULT 0,
  repeat_interval_sec INTEGER NOT NULL DEFAULT 0,
  escalate_at INTEGER NOT NULL DEFAULT 0,
  escalated_at INTEGER NOT NULL DEFAULT 0,
  escalation_state TEXT NOT NULL DEFAULT 'none' CHECK(escalation_state IN ('none','armed','fired','cancelled')),
  escalate_channel_ids_json TEXT NOT NULL DEFAULT '[]',
  signal_id TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE INDEX notify_groups_escalate ON notify_groups(escalation_state, escalate_at);
CREATE TABLE notify_deliveries(
  id TEXT PRIMARY KEY,
  channel_id TEXT NOT NULL,
  signal_id TEXT NOT NULL REFERENCES notify_signals(id) ON DELETE CASCADE,
  group_key TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK(state IN ('queued','leased','sent','failed','dead','cancelled')),
  attempt INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL DEFAULT 0,
  lease_token TEXT NOT NULL DEFAULT '',
  lease_until INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE INDEX notify_deliveries_due ON notify_deliveries(state, next_attempt_at);
CREATE INDEX notify_deliveries_group ON notify_deliveries(group_key, state);
CREATE INDEX notify_deliveries_created ON notify_deliveries(created_at DESC, id DESC);
CREATE TABLE notify_delivery_attempts(
  id TEXT PRIMARY KEY,
  delivery_id TEXT NOT NULL REFERENCES notify_deliveries(id) ON DELETE CASCADE,
  attempt INTEGER NOT NULL,
  outcome TEXT NOT NULL,
  status_code INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  latency_ms INTEGER NOT NULL DEFAULT 0,
  at INTEGER NOT NULL);
CREATE INDEX notify_delivery_attempts_del ON notify_delivery_attempts(delivery_id, attempt);
CREATE TABLE notify_forward_active(
  fingerprint TEXT PRIMARY KEY,
  state TEXT NOT NULL CHECK(state IN ('firing','resolved')),
  acked_state TEXT NOT NULL DEFAULT 'none' CHECK(acked_state IN ('none','firing','resolved')),
  state_seq INTEGER NOT NULL DEFAULT 0,
  severity TEXT NOT NULL CHECK(severity IN ('info','warning','error','critical')),
  topic TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT '',
  repeat_count INTEGER NOT NULL DEFAULT 1,
  flap_count INTEGER NOT NULL DEFAULT 0,
  first_fired_at INTEGER NOT NULL DEFAULT 0,
  last_fired_at INTEGER NOT NULL DEFAULT 0,
  last_resolved_at INTEGER NOT NULL DEFAULT 0,
  payload_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX notify_forward_active_seq ON notify_forward_active(state_seq);
CREATE INDEX notify_forward_active_state ON notify_forward_active(state, fingerprint);
CREATE TABLE notify_forward_events(
  event_seq INTEGER PRIMARY KEY,
  severity TEXT NOT NULL CHECK(severity IN ('info','warning','error','critical')),
  topic TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL,
  created_at INTEGER NOT NULL);
CREATE TABLE notify_forward_meta(
  id INTEGER PRIMARY KEY CHECK(id=1),
  spoke_epoch TEXT NOT NULL,
  hub_epoch TEXT NOT NULL DEFAULT '',
  acked_state_seq INTEGER NOT NULL DEFAULT 0,
  acked_event_seq INTEGER NOT NULL DEFAULT 0,
  acked_overflow_seq INTEGER NOT NULL DEFAULT 0,
  next_state_seq         INTEGER NOT NULL DEFAULT 0,
  next_event_seq         INTEGER NOT NULL DEFAULT 0,
  overflow_dropped INTEGER NOT NULL DEFAULT 0,
  overflow_by_topic_json TEXT NOT NULL DEFAULT '{}',
  overflow_top_fp_json TEXT NOT NULL DEFAULT '{}',
  overflow_last_at INTEGER NOT NULL DEFAULT 0,
  overflow_active INTEGER NOT NULL DEFAULT 0,
  overflow_seq INTEGER NOT NULL DEFAULT 0);
CREATE TABLE notify_routes(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  priority INTEGER NOT NULL DEFAULT 100,
  enabled INTEGER NOT NULL DEFAULT 1,
  matchers_json TEXT NOT NULL DEFAULT '[]',
  channel_ids_json TEXT NOT NULL DEFAULT '[]',
  continue_chain INTEGER NOT NULL DEFAULT 0,
  group_by_json TEXT NOT NULL DEFAULT '[]',
  group_wait_sec INTEGER NOT NULL DEFAULT 0,
  repeat_interval_sec INTEGER NOT NULL DEFAULT 0,
  escalate_after_sec INTEGER NOT NULL DEFAULT 0,
  escalate_channel_ids_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE notify_silences(
  id TEXT PRIMARY KEY,
  matchers_json TEXT NOT NULL DEFAULT '[]',
  starts_at INTEGER NOT NULL,
  ends_at INTEGER NOT NULL,
  comment TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE INDEX notify_silences_window ON notify_silences(starts_at, ends_at);
CREATE TABLE notify_inhibit_rules(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  enabled INTEGER NOT NULL DEFAULT 1,
  source_matchers_json TEXT NOT NULL DEFAULT '[]',
  target_matchers_json TEXT NOT NULL DEFAULT '[]',
  equal_labels_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE notify_node_cursors(
  node_id TEXT PRIMARY KEY,
  spoke_epoch TEXT NOT NULL DEFAULT '',
  last_state_seq INTEGER NOT NULL DEFAULT 0,
  last_event_seq INTEGER NOT NULL DEFAULT 0,
  last_overflow_seq INTEGER NOT NULL DEFAULT 0,
  last_snapshot_id TEXT NOT NULL DEFAULT '',
  snapshot_in_progress INTEGER NOT NULL DEFAULT 0,
  overflow_active INTEGER NOT NULL DEFAULT 0,
  lag_estimate INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE account_settings(account TEXT NOT NULL REFERENCES identity_accounts(account) ON DELETE CASCADE,
  key TEXT NOT NULL, value TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(account, key));
CREATE TABLE setting_policies(key TEXT PRIMARY KEY, lock TEXT, floor INTEGER,
  updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL, CHECK(lock IS NOT NULL OR floor IS NOT NULL));
CREATE TABLE audit(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL,
  phase TEXT NOT NULL CHECK(phase IN ('intent','result')),
  request_id TEXT NOT NULL, account TEXT NOT NULL, via TEXT NOT NULL, op TEXT NOT NULL, target TEXT NOT NULL, request_sha256 TEXT NOT NULL, body TEXT NOT NULL,
  decision TEXT NOT NULL, rule TEXT NOT NULL, detail TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT NOT NULL,
  exec_seq INTEGER NOT NULL DEFAULT 0,
  reason_code TEXT NOT NULL, roles TEXT NOT NULL, authz_revision INTEGER NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX audit_request ON audit(request_id, phase);
CREATE INDEX audit_target ON audit(target, seq);
CREATE INDEX audit_ts ON audit(ts);
CREATE INDEX audit_account_seq ON audit(account, seq);
CREATE TABLE event_cursor(stream TEXT PRIMARY KEY, seq INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE event_stream(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL CHECK(source IN ('agent','control')),
  source_seq INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL, subject TEXT NOT NULL, data TEXT NOT NULL);
CREATE UNIQUE INDEX event_stream_agent ON event_stream(source_seq) WHERE source='agent';
CREATE TABLE request_commits(request_id TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '');
CREATE TABLE plan_pending(request_id TEXT PRIMARY KEY, kind TEXT NOT NULL, data BLOB NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE reconcile_drift(
  service TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  drift TEXT NOT NULL,
  since INTEGER NOT NULL, checked_at INTEGER NOT NULL,
  phase TEXT NOT NULL, phase_since INTEGER NOT NULL);
CREATE TABLE node_hub(
  id INTEGER PRIMARY KEY CHECK(id=1),
  mode TEXT NOT NULL CHECK(mode IN ('off','on')),
  node_id TEXT NOT NULL DEFAULT '',
  hub_endpoint TEXT NOT NULL DEFAULT '',
  ca_cert_pem TEXT NOT NULL DEFAULT '',
  heartbeat_sec INTEGER NOT NULL,
  offline_sec INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  node_cert_pem TEXT NOT NULL DEFAULT '',
  node_key_sealed BLOB,
  hub_server_cert_pem TEXT NOT NULL DEFAULT '',
  hub_server_key_sealed BLOB,
  listen TEXT NOT NULL DEFAULT '',
  applied_gen INTEGER NOT NULL DEFAULT 0,
  local_name TEXT NOT NULL DEFAULT '',
  local_labels TEXT NOT NULL DEFAULT '{}',
  local_joined_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE node_platform_keys(
  id INTEGER PRIMARY KEY CHECK(id=1),
  priv_sealed BLOB,
  ca_cert_pem TEXT NOT NULL);
CREATE TABLE nodes(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  labels TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('joining','online','offline','revoked')),
  cert_fp TEXT NOT NULL DEFAULT '',
  prev_cert_fp TEXT NOT NULL DEFAULT '',
  public_key TEXT NOT NULL DEFAULT '',
  joined_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0,
  offline_after INTEGER NOT NULL DEFAULT 0,
  applied_gen INTEGER NOT NULL DEFAULT 0,
  pending_gen INTEGER NOT NULL DEFAULT 0,
  inventory_json TEXT NOT NULL DEFAULT '',
  inventory_as_of INTEGER NOT NULL DEFAULT 0,
  host_capabilities_json TEXT NOT NULL DEFAULT '',
  host_capabilities_as_of INTEGER NOT NULL DEFAULT 0);
CREATE TABLE node_tokens(
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('once','reusable')),
  label TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL DEFAULT 0,
  uses_left INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE node_desired(
  node_id TEXT PRIMARY KEY,
  generation INTEGER NOT NULL,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  intents_json TEXT NOT NULL,
  signature TEXT NOT NULL);
CREATE TABLE node_sync_jobs(
  id TEXT PRIMARY KEY,
  source_node_id TEXT NOT NULL DEFAULT '',
  targets TEXT NOT NULL,
  objects TEXT NOT NULL,
  conflict TEXT NOT NULL CHECK(conflict IN ('reject','source_wins')),
  phase TEXT NOT NULL,
  error TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  payload_sha256 TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL DEFAULT '',
  target_results TEXT NOT NULL DEFAULT '[]');
CREATE TABLE node_restore_jobs(
  id TEXT PRIMARY KEY,
  source_node_id TEXT NOT NULL,
  target_node_id TEXT NOT NULL,
  service_name TEXT NOT NULL,
  archive TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  remaps TEXT NOT NULL,
  phase TEXT NOT NULL,
  error TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  payload_json TEXT NOT NULL DEFAULT '',
  target_results TEXT NOT NULL DEFAULT '[]');
CREATE TABLE node_pending_confirms(
  job_id TEXT PRIMARY KEY,
  service TEXT NOT NULL,
  archive TEXT NOT NULL,
  content_sha256 TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  ok INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL);
CREATE TABLE sso_accounts(
  username TEXT PRIMARY KEY,
  display_name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  groups TEXT NOT NULL DEFAULT '[]',
  password_hash TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE sso_sessions(
  id_hash TEXT PRIMARY KEY,
  username TEXT NOT NULL REFERENCES sso_accounts(username) ON DELETE CASCADE,
  groups TEXT NOT NULL DEFAULT '[]',
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL);
CREATE INDEX sso_sessions_exp ON sso_sessions(expires_at);
CREATE TABLE sso_keys(
  id TEXT PRIMARY KEY,
  pub BLOB NOT NULL,
  priv_sealed BLOB NOT NULL,
  created_at INTEGER NOT NULL DEFAULT 0,
  retired_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE sso_verify_keys(
  id TEXT PRIMARY KEY,
  pub BLOB NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE sso_oidc_keys(
  id TEXT PRIMARY KEY,
  alg TEXT NOT NULL CHECK(alg IN ('EdDSA','ES256','RS256')),
  sealed BLOB NOT NULL,
  public BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  retired_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE sso_oidc_clients(
  id TEXT PRIMARY KEY,
  sign_alg TEXT NOT NULL DEFAULT 'EdDSA' CHECK(sign_alg IN ('EdDSA','ES256','RS256')),
  secret_sha256 TEXT NOT NULL DEFAULT '',
  redirect_uris TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL);
CREATE TABLE sso_oidc_codes(
  code_sha256 TEXT PRIMARY KEY,
  client TEXT NOT NULL,
  username TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  challenge TEXT NOT NULL,
  scope TEXT NOT NULL,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL);
CREATE TABLE jit_grants(
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  account TEXT NOT NULL,
  host_user TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK(state IN ('pending','active','revoking','revoked','expired')),
  ttl_seconds INTEGER NOT NULL,
  granted_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER NOT NULL DEFAULT 0,
  session_id TEXT NOT NULL DEFAULT '',
  binding_kind TEXT NOT NULL DEFAULT '',
  binding_epoch TEXT NOT NULL DEFAULT '');
CREATE INDEX jit_grants_exp ON jit_grants(state, expires_at);
CREATE INDEX jit_grants_session ON jit_grants(binding_kind, session_id, state);
CREATE TABLE telemetry_rollup_1m(
  node_id TEXT NOT NULL,
  bucket_ts INTEGER NOT NULL,
  sample_count INTEGER NOT NULL,
  cpu_avg REAL,
  cpu_max REAL,
  cpu_iowait_avg REAL,
  cpu_steal_avg REAL,
  load1_avg REAL,
  load1_max REAL,
  mem_used_avg INTEGER,
  mem_used_max INTEGER,
  mem_total INTEGER,
  swap_used_max INTEGER,
  swap_total INTEGER,
  disk_used_max INTEGER,
  disk_total INTEGER,
  disk_io_util_avg REAL,
  disk_read_bps_avg REAL,
  disk_write_bps_avg REAL,
  net_rx_bps_avg REAL,
  net_rx_bps_max REAL,
  net_tx_bps_avg REAL,
  net_tx_bps_max REAL,
  tcp_estab_max INTEGER,
  psi_cpu_avg REAL,
  psi_io_avg REAL,
  PRIMARY KEY(node_id, bucket_ts));
CREATE INDEX telemetry_rollup_1m_ts ON telemetry_rollup_1m(bucket_ts);
CREATE TABLE telemetry_rollup_10m(
  node_id TEXT NOT NULL,
  bucket_ts INTEGER NOT NULL,
  sample_count INTEGER NOT NULL,
  cpu_avg REAL,
  cpu_max REAL,
  cpu_iowait_avg REAL,
  cpu_steal_avg REAL,
  load1_avg REAL,
  load1_max REAL,
  mem_used_avg INTEGER,
  mem_used_max INTEGER,
  mem_total INTEGER,
  swap_used_max INTEGER,
  swap_total INTEGER,
  disk_used_max INTEGER,
  disk_total INTEGER,
  disk_io_util_avg REAL,
  disk_read_bps_avg REAL,
  disk_write_bps_avg REAL,
  net_rx_bps_avg REAL,
  net_rx_bps_max REAL,
  net_tx_bps_avg REAL,
  net_tx_bps_max REAL,
  tcp_estab_max INTEGER,
  psi_cpu_avg REAL,
  psi_io_avg REAL,
  PRIMARY KEY(node_id, bucket_ts));
CREATE INDEX telemetry_rollup_10m_ts ON telemetry_rollup_10m(bucket_ts);
CREATE TABLE telemetry_traffic_monthly(
  node_id TEXT NOT NULL,
  month TEXT NOT NULL,
  rx_bytes INTEGER NOT NULL DEFAULT 0,
  tx_bytes INTEGER NOT NULL DEFAULT 0,
  last_rx INTEGER NOT NULL DEFAULT 0,
  last_tx INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(node_id, month));
CREATE TABLE backup_recovery_keys(
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL UNIQUE,
  pub_x25519 BLOB NOT NULL CHECK(length(pub_x25519) = 32),
  active INTEGER NOT NULL CHECK(active IN (0, 1)),
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  retired_at INTEGER);
CREATE UNIQUE INDEX backup_recovery_keys_active ON backup_recovery_keys(active) WHERE active = 1;
CREATE TABLE backup_targets(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK(kind IN ('s3', 'sftp', 'filesystem')),
  node_id TEXT REFERENCES nodes(id) ON DELETE RESTRICT,
  config_json TEXT NOT NULL,
  secret_sealed BLOB,
  target_key_sealed BLOB,
  transfer_mode TEXT NOT NULL CHECK(transfer_mode IN ('direct', 'hub_relay')),
  network_scope TEXT NOT NULL CHECK(network_scope IN ('public', 'private_allowed')),
  conditional_create TEXT NOT NULL CHECK(conditional_create IN ('required', 'unsupported')),
  retention_lock_json TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0, 1)),
  probe_state TEXT NOT NULL DEFAULT 'unprobed' CHECK(probe_state IN ('unprobed', 'passed', 'failed')),
  probe_detail TEXT NOT NULL DEFAULT '',
  probed_at INTEGER,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  CHECK((kind = 'filesystem') = (secret_sealed IS NULL)),
  CHECK(kind = 'filesystem' OR node_id IS NULL));
CREATE TABLE backup_policies(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  source_kind TEXT NOT NULL CHECK(source_kind IN ('hub_control', 'service_docker', 'service_systemd_dir', 'host_paths')),
  node_id TEXT REFERENCES nodes(id) ON DELETE RESTRICT,
  source_spec_json TEXT NOT NULL,
  target_id TEXT NOT NULL REFERENCES backup_targets(id) ON DELETE RESTRICT,
  schedule_expr TEXT NOT NULL,
  timezone TEXT NOT NULL,
  misfire_policy TEXT NOT NULL CHECK(misfire_policy IN ('skip', 'run_once')),
  retention_json TEXT NOT NULL,
  verify_schedule_expr TEXT,
  restore_drill_days INTEGER NOT NULL CHECK(restore_drill_days >= 0),
  failure_alert_threshold INTEGER NOT NULL CHECK(failure_alert_threshold >= 1),
  enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0, 1)),
  next_run_at INTEGER,
  next_verify_at INTEGER,
  last_run_at INTEGER,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  chain_head_sha256 TEXT NOT NULL DEFAULT '',
  chain_anchor_sha256 TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  CHECK(source_kind != 'hub_control' OR node_id IS NULL));
CREATE INDEX backup_policies_due ON backup_policies(enabled, next_run_at);
CREATE UNIQUE INDEX backup_policies_hub_control ON backup_policies(source_kind) WHERE source_kind = 'hub_control';
CREATE TABLE backup_runs(
  id TEXT PRIMARY KEY,
  policy_id TEXT REFERENCES backup_policies(id) ON DELETE SET NULL,
  policy_name TEXT NOT NULL,
  node_id TEXT,
  trigger_kind TEXT NOT NULL CHECK(trigger_kind IN ('scheduled', 'manual', 'verify')),
  scheduled_for INTEGER,
  state TEXT NOT NULL CHECK(state IN ('pending', 'running', 'succeeded', 'failed', 'cancelled', 'interrupted', 'skipped')),
  cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0, 1)),
  lease_token TEXT NOT NULL DEFAULT '',
  started_at INTEGER,
  finished_at INTEGER,
  bytes_written INTEGER NOT NULL DEFAULT 0,
  error_code TEXT NOT NULL DEFAULT '',
  error_detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL);
CREATE INDEX backup_runs_policy ON backup_runs(policy_id, created_at DESC);
CREATE INDEX backup_runs_state ON backup_runs(state);
CREATE UNIQUE INDEX backup_runs_scheduled_once ON backup_runs(policy_id, scheduled_for)
  WHERE trigger_kind = 'scheduled' AND scheduled_for IS NOT NULL;
CREATE TABLE backup_snapshots(
  id TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL REFERENCES backup_policies(id) ON DELETE RESTRICT,
  target_id TEXT NOT NULL REFERENCES backup_targets(id) ON DELETE RESTRICT,
  run_id TEXT NOT NULL REFERENCES backup_runs(id) ON DELETE RESTRICT,
  object_key TEXT NOT NULL,
  manifest_key TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  prev_manifest_sha256 TEXT NOT NULL,
  ciphertext_sha256 TEXT NOT NULL,
  ciphertext_bytes INTEGER NOT NULL CHECK(ciphertext_bytes > 0),
  envelope_kind TEXT NOT NULL CHECK(envelope_kind IN ('recovery_x25519', 'target_key')),
  recovery_key_fp TEXT,
  verify_state TEXT NOT NULL DEFAULT 'unverified'
    CHECK(verify_state IN ('unverified', 'verified_integrity', 'verified_restore', 'verify_failed')),
  verified_at INTEGER,
  pinned INTEGER NOT NULL DEFAULT 0 CHECK(pinned IN (0, 1)),
  created_at INTEGER NOT NULL,
  deleted_at INTEGER,
  tombstone_key TEXT,
  UNIQUE(target_id, object_key),
  CHECK((envelope_kind = 'recovery_x25519') = (recovery_key_fp IS NOT NULL)),
  CHECK(deleted_at IS NOT NULL OR tombstone_key IS NULL));
CREATE INDEX backup_snapshots_policy ON backup_snapshots(policy_id, created_at DESC) WHERE deleted_at IS NULL;
CREATE TABLE backup_leases(
  policy_id TEXT PRIMARY KEY REFERENCES backup_policies(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL UNIQUE REFERENCES backup_runs(id) ON DELETE CASCADE,
  lease_token TEXT NOT NULL,
  leased_until INTEGER NOT NULL);
CREATE TABLE monitor_firing_alerts(
  alert_key TEXT PRIMARY KEY,
  service_id TEXT NOT NULL,
  service_name TEXT NOT NULL,
  rule_json TEXT NOT NULL,
  measure REAL NOT NULL,
  since INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE INDEX monitor_firing_alerts_service ON monitor_firing_alerts(service_id);
CREATE TABLE ctl_outbox(
  id TEXT PRIMARY KEY,
  topic TEXT NOT NULL,
  dedupe_key TEXT NOT NULL UNIQUE,
  payload TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','leased','sent','dead')),
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 10,
  next_attempt_at INTEGER NOT NULL DEFAULT 0,
  lease_token TEXT NOT NULL DEFAULT '',
  lease_until INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE INDEX ctl_outbox_due ON ctl_outbox(state, next_attempt_at, lease_until, created_at);

```
<!-- schema:ctl:end -->

## 审计链（两层）

两个库各有一条 `audit` 链，算法相同：`hash = sha256(prev_hash || canonical_json(记录除 hash 外的字段))`，创世 `prev_hash` 为 64 个 0。

- **控制服务授权审计**（`ctl.db`）：每个请求先记一条 `phase=intent`（谁、经哪个渠道、哪个操作、请求摘要、决定、规则、理由），执行后记 `phase=result`（结果、错误码；经 `plan.apply` 执行的变更带主机代理 exec_log 的 `exec_seq`）。被拒绝的请求同样一条意图一条结果；意图写不进即拒绝。用 `airctl audit authz list|verify`（op `audit.authz.list`、`audit.authz.verify`，控制服务操作，仅管理员）查询与校验。
- **主机代理执行审计**（`airctl.db` `exec_log`）：每个请求在执行前记一条 `phase=intent`（调用方 `local-root` 或 `control-service` 带代理的账号与 `ctl:<规则>`；Journaled 操作带去掉敏感字段的请求），执行后记 `phase=result`（结果、错误码、journal 操作 id；plan 带各步骤结果）。意图写不进即拒绝；崩溃留下的意图在启动时按 journal 补结算（ok 或 `AIR-INTERRUPTED`）。用 `airctl audit exec list|verify|flush`（op `audit.exec.*`，主机代理操作，经控制服务转发，仅管理员）查询与校验，`audit.exec.verify` 从头重算；每条记录按持久化位置送进 journald（`MESSAGE_ID=airctl-exec-log`、`AIRCTL_EXEC_SEQ`、`AIRCTL_EXEC_PHASE`、`AIRCTL_EXEC_REQUEST`、`AIRCTL_EXEC_HASH`，原生协议 `/run/systemd/journal/socket`）：启动时、每 10 秒、关闭时与 `audit.exec.flush` 时，至少送达一次，失败只告警。

## 操作日志（journal）状态机

```
planned ──▶ prepared ──▶ applied ──▶ committed
   │            │            │
   └────────────┴────────────┴──▶ rolled_back
```

- `planned`：意图与计划入库（同一事务里预占对象，防并发）。
- `prepared`：外部副作用的"撤销材料"已就位（旧 unit 原文、旧 authorized_keys、旧 drop-in 存进 `.airctl/backups/operations/<op_id>/`，`undo` 记路径与 sha256）。
- `applied`：外部副作用已执行。
- `committed`：live 已核对，库内对象（services/sshkeys/…）与 `committed` 在**同一事务**提交。
- 主机代理启动时扫描非终态的操作，交给该操作类型的 Recoverer：
  - `planned`：没有副作用 → `rolled_back`；
  - `prepared` / `applied`：核对 live；live 已等于目标 → 补提交；否则按 `undo` 还原 → `rolled_back`。
- 每个写用例必须注册 Recoverer；架构测试检查"写操作表 = Recoverer 表"。

## 监控与通知表

- `fs_items`（airctl.db）：上次完整扫描看到的条目（路径、类型、属主、模式、分类 registered/external/system/ignored）。时间为 unix 毫秒（严格单调）。
- `fs_scans`（airctl.db）：每次扫描（full/incremental）的开始、结束、是否完整、条目数、finding 数。
- `monitor_findings`（ctl.db）：由控制服务按主机代理的 `monitor.scanned` 报告写入；去重键 `sha256(kind|subject|规范化 detail)`；同键未解决的只有一条（唯一索引）；时间取扫描的开始时间；连续两次完整扫描都不再出现才标记 resolved。
- `notifications`（ctl.db）：收件箱本身；同 dedupe 键再次通知时 `count+1` 并清掉已读标记；受众 `admins`、`account`（账号）或 `role`（角色）。主机代理只发 `notify.drafted` 事件，由控制服务读取后写入。
- `notification_reads`（ctl.db）：按读者记已读。
- `notification_deliveries`（ctl.db）：每个外发通道的投递结果。
