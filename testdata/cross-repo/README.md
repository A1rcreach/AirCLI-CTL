# Cross-repo shared vectors

Single source of truth for boundary vectors shared by AirCLI-CTL and AirCLI-Web.

| File | Consumers |
| --- | --- |
| `schedule-next-vectors.json` | CTL `internal/primitive/schedule`; Web `src/primitive/schedule` |
| `retention-evaluate-vectors.json` | CTL `internal/control/domain/backup`; Web when Evaluate is mirrored |

## Web接入方式

1. **本任务只改 CTL**：夹具落在本目录，CTL 测试从这里加载。
2. **Web 后续批次**：不要继续手抄向量。任选其一：
   - CI 校验：把本文件拷进 Web fixture（或 git submodule / 同 monorepo 相对路径），用指纹或深比较断言名称、顺序、字段与 CTL 一致；
   - 运行时读取：测试里 `fs.readFile` / `import` 本 JSON（无新网络依赖）。
3. 错误码约定：`expectErr` 取 `ErrNoMatch` / `ErrInvalidExpr`（与 Go sentinel 同名；Web 用空结果表达 ErrNoMatch）。
4. 禁止只改一端：任何向量变更必须先改本目录，再让两端测试同绿。
