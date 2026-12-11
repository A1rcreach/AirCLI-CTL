# Phase 21 落地记录：ops 不能 su 到 root

> 日期：2026-12-11。任务：用户问“限制ops没法su切换root？我说的是现在”——
> 针对当前状态线上实查，再把存在的口子堵上。决定见
> `decisions/adr-012-ops-cannot-su-root.md`，测试文件
> `tests/test_phase21_ops_no_su_root.py`（11 个：6 个纯函数 + 5 个线上回归）。
>
> 背景：Phase 18 让 airctl 谁都能吊起、内部默认以 ops 执行。
> 如果 ops 本身在 airctl `_privileged` 通道之外还有一条到 root
> shell 的路，这个设计就是任何调用方的 root 逃逸。本期先线上
> 实查、再纵深防御。

## 1. 线上实查（改动前）

| 检查 | 结果 |
|---|---|
| `passwd -S root` | `P`（密码已设置，可用；2026-12-10 设置）。**不是锁定状态。** 谁知道这个密码未知 |
| `passwd -S ops` | `L`（已锁定） |
| `id ops` | uid 1002，只在 ops 组；不在 sudo 组 |
| `sudo -l -U ops` | 只有两行：`(root) NOPASSWD: /aircreach/.system/airctl/airctl _privileged` 与 `(ops) NOPASSWD: /aircreach/.system/airctl/airctl` |
| `getent passwd ops` | home 是 `/aircreach`，shell `/bin/bash`；`/home/ops` 不存在，`/aircreach/.ssh` 不存在——没有 SSH 登录路 |
| `/etc/pam.d/su` | `pam_wheel.so` 行全是注释掉的，没有任何组限制；任何用户都能走到密码校验 |
| `sudo -u ops su - root -c id`（改动前） | 走到密码提示，`su: Authentication failure`（stdin 已关闭） |
| `sudo -u ops sudo -i` | `sudo: a password is required`，被拒 |

结论：**没有已证实的可用逃逸路，但防御只有单层——“root 密码没人知道”。**
root 密码是设好的（P），不是锁定的（L）。一旦这个密码被人知道、
猜中或泄露，ops 可以直接 `su` 到 root，完全绕开 airctl。
这不是“锁住了”，是“靠保密”，必须再加一层。

## 2. 改动：直接改动，不是 airctl 托管写操作

`/etc/pam.d/su` 第 7 行新增一行，紧跟 `auth sufficient pam_rootok.so`
（第 6 行）之后、`@include common-auth` 之前：

```
auth       required   pam_wheel.so group=sudo
```

为什么是直接改动：PAM 是 airctl 清单之外的系统认证配置，只有一行
静态内容，基本不会再变；为它新建特权 helper 动作 + CLI + 审计接线
不成比例。直接改动的代价是必须把备份、验证、回滚写死在文档里，
本节就是那份记录：

- 备份：`/aircreach/backups/2026-12-11-airctl-phase21-ops-no-su-root/`
 （含 `pam.d-su.orig` md5 `60fbbe65c90d741bc0d380543cefe8af`、
  `group.orig`、`sudoers.orig`、`sudoers.d/`、`airctl-tree`、
  `installs.json`、`observed.json`、`audit.jsonl`，
  以及 `passwd-state.txt`——只有 `passwd -S` 的状态行，
  没有 shadow 内容）。
- 回滚：`sudo cp <备份>/pam.d-su.orig /etc/pam.d/su`，再跑 §3 的
  反向探针确认 ops 回到“走到密码提示”（即限制已撤）。
- 校验只认 live 探针，不只看配置文件：改完立刻跑了 §3 的全部探针。
- 新增的 `airctl_pkg/domain/pam.py` 是纯函数（解析、校验、渲染、
  组判定），供测试与日后 `status` / `audit` 复用同一份判定逻辑；
  它不写文件——写文件那一步就是上面这行直接改动。
- `pam_wheel.so` 已确认存在（`/usr/lib/aarch64-linux-gnu/security/pam_wheel.so`）。

## 3. 验证（改动后，全部线上实测）

| 探针 | 结果 |
|---|---|
| `sudo -u ops su - root -c id` | `su: Permission denied`——**连密码都不问**，在 PAM 层就被拒；即使密码正确也进不去 |
| `sudo -u ops su root` | 同上，`su: Permission denied` |
| `sudo -u ops sudo -i` | 仍被拒（`a password is required`），与改动前一致 |
| `su - root -c id`（ubuntu 身份，stdin 关闭） | 走到 `Password:` 提示后 `Authentication failure`——ubuntu 在 sudo 组，照常通过 pam_wheel，只输错/没输密码 |
| `airctl ssh list`（ubuntu） | 正常，grok/cue 各 1 把 active 密钥 |
| `airctl status`（ubuntu） | 正常，drift 仍是基线 |
| `airctl health`（ubuntu） | UP：66 条记录，hash 链通过，缺口 1 条（已确认 1、未确认 0） |
| `airctl audit-log verify`（ubuntu） | 链通过 |
| grok SSH 登录探针 | 通：`uid=1003(grok) gid=1004(grok) groups=1004(grok),1003(bots)` |
| cue SSH 登录探针 | 通：`uid=1004(cue) gid=1005(cue) groups=1005(cue),1003(bots)` |

服务器全量测试：**787/787**（776 基线 + 本期 11 个；`sudo env -u
SUDO_USER python3 -m unittest discover -s tests`，以 root 跑）。

## 4. 改动的文件

| 文件 | 改动 |
|---|---|
| `/etc/pam.d/su`（服务器，直接改动） | 第 7 行加 `auth required pam_wheel.so group=sudo` |
| `airctl_pkg/domain/pam.py`（新增） | 纯函数：`restriction_status`、`validate_su_config`、`ensure_restriction`（幂等；组不对或找不到锚点时拒绝，不静默改写）、`may_su_to_root` |
| `tests/test_phase21_ops_no_su_root.py`（新增） | 11 个：6 个纯函数（改前夹具与备份的原文逐字节一致）+ 5 个线上回归（只在服务器以 root 跑，本机自动跳过） |

部署：两个新文件逐个 scp + sudo cp、md5 一致（`pam.py`
`9ef5cf99170fbceff28a6e137cf0d00d`、测试 `f8bbc0b7df7baada4f50df8355287095`）。

## 5. 残余风险（如实说）

- `_privileged` 仍是唯一按设计的 root 路（白名单动作 + RBAC
  system/ops）。pam_wheel 没有动它，也没有动 sudoers。
- **root 密码仍是设好的（P），本期没动它。** 这是用户的凭证，
  是否锁定由用户另行决定；锁定不影响密钥登录与 airctl，但会
  改变 root 的认证状态，所以不在本期顺手做。
- 知道 root 密码且在 sudo 组的人（现在只有 ubuntu）仍能 su 到
  root——这是有意的：ubuntu 是管理员。pam_wheel 挡的是
  “不在 sudo 组的人”，sudoers 管的是“谁能 sudo”；两道是
  不同的门，别混为一谈。
- 直接改动没有进 airctl 审计日志：`airctl audit-log` 里没有
  这次 PAM 改动的记录（审计只审 airctl 自己的写操作）。改动
  的事实只留在这份历史文档与 §2 的备份里。
