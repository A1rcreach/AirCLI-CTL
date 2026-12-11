# ADR-007：写操作先 plan、再 apply，apply 时重查 live 状态

- 状态：已决定（2026-12-11，精修 R-04）
- 来源：设计文档 §11.4；精修文档 R-04。

## 背景

写命令直接动手，动手前没人能 review，动手时 live 状态变了也不知道（TOCTOU）。

## 决定

plan 是一个带 hash、可 review 的对象；`--plan` 只出 plan 不写东西；apply 时重查 live hash，变了就拒绝。先上 `ssh add`、`sshd config set`、`service install`。

## 后果

- 无操作产生空步骤 plan（`changed=false`）。
- 完整设计见 `modules/plan-reconcile.md` §11.4。
