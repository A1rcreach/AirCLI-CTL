# 由代码生成的架构视图

- `index.html`：可交互的 3D 分层视图，单文件，直接用浏览器打开，不需要联网。每层是 z 轴上的一个平面，模块在平面里成簇。可以拖动旋转、滚轮缩放、点击包查看详情，也可以按层开关；违规的依赖画成红线。
- `graph.json`：同一份数据，包括节点（包、层、模块、行数、文件）和边（内部 import，违规会标出）。

两个文件都由 `tools/archgraph` 生成，不要手改。重新生成（在仓库根目录运行）：

```
go run ./tools/archgraph
```

层的划分直接读 `internal/archtest/layers.go` 的 `Layers`，和 archtest 用的是同一张表。`go test ./tools/archgraph` 会在包、层或 import 与这里的 `graph.json` 不一致时失败，提示重新生成。只有行数变化时不会失败。
