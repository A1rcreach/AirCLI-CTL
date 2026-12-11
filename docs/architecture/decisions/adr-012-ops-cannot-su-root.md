# ADR-012：ops 不能 su 到 root（pam_wheel 纵深防御）

> 日期：2026-12-11（Phase 21）。状态：已决定、已落地。
> 背景：Phase 18 之后任何人都能吊起 airctl、内部默认以 ops 执行。
> 线上实查发现：ops 密码已锁定、无 SSH、无 sudo，但 root 密码是
> 设好的（`passwd -S root` 为 P，不是 L），且 /etc/pam.d/su 里
> pam_wheel 全是注释——ops 到 root 之间只隔着“root 密码没人知道”
> 这一层。

## 决定

su 到 root 只允许 sudo 组成员：`/etc/pam.d/su` 里
`auth sufficient pam_rootok.so` 之后加一行：

```
auth       required   pam_wheel.so group=sudo
```

## 规则

1. **特权通道只有一个。** `_privileged` helper（白名单动作 +
   RBAC 只认 system/ops）仍是唯一按设计的 root 路。本决定不
   改变它，也不给它加例外。
2. **这是第二层，不是替代。** pam_wheel 不替代密码保密：root
   密码仍应被当作秘密；它替代的是“只有保密这一层”的局面。
   即使 root 密码泄露，不在 sudo 组的人也到不了密码校验。
3. **root 本人不受影响。** `pam_rootok.so` 仍在第一行、sufficient：
   root 自己 su 不走密码也不走 pam_wheel。限制行必须放在它
   之后、`@include common-auth` 之前，否则要么挡住 root，
   要么根本不生效。
4. **ubuntu 不受影响。** ubuntu 在 sudo 组：照常走到密码校验，
   不知道 root 密码仍进不去。sudo 组是 Ubuntu 的管理组，
   不用新建 wheel 组。
5. **改动本身是直接改动。** PAM 是 airctl 清单外的系统认证配置，
   只有一行静态内容：直接改文件、备份、live 探针验证、文档
   留痕，不为它新建特权 helper 动作与 CLI。校验逻辑放在
   `airctl_pkg/domain/pam.py`（纯函数），供测试与日后复用；
   直接改动不进 airctl 审计日志——这是已知缺口，写在
   Phase 21 历史文档 §5 里，不假装它被审计了。
6. **校验只认 live 探针。** 改完必须跑反向探针（ops su root
   得 `Permission denied`，且不出现密码提示）与正向探针
   （ubuntu su 仍走到密码提示、airctl 仍可用、grok/cue 登录
   仍通）。只看配置文件改没改，不算验证通过。
7. **root 密码状态不在本决定范围内。** root 密码仍是设好的，
   本期不锁定、不改动——那是用户的凭证，另行决定。锁定不
   影响密钥登录与 airctl，但会改变 root 的认证状态，不顺手做。
