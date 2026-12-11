"""审计模块（Phase 9，见 docs/ARCHITECTURE-ssh-systemd.md §10）。

审计是独立的横切关注点，不是业务模块的附属品：

- 业务代码不知道审计的存在。业务模块只发布领域事件（Phase 6
  总线）；审计订阅事件，把写操作变成耐久、可查询的审计记录。
  写命令的拒绝 / 失败没有事件，所以由 CLI 边界的一次性包装器
  （audit/boundary.py + AuditRecorder.command_span）在命令出口处
  补记——包装器在 L4/L3 边界，不在业务函数体内。
- 本包不 import 任何业务模块（services/* 的业务逻辑、
  platform/*、plugins/*、interfaces/*）；只依赖事件包（订阅源）、
  统一日志包（airctl_pkg.log，审计记录是它上面的一个投影）、
  settings 与 domain.errors。反方向也一样：domain/* 与 services/*
  的业务文件不得 import 本包（tests/test_phase9_audit.py 用源码
  扫描守住这条边界）。
"""
