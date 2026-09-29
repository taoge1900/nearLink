# 可挂载目录（本构建能被组成成什么）

> **谁读这个文件**：想让 nearLink 变成别的样子的 agent 或人。组成文件里能写什么名字，只由
> `crates/nearlink-engine/src/plugins.rs` 的 `CATALOGUE` 决定，本文档是它的投影。
> **防漂移**：`cargo test -p nearlink-engine catalogue_doc_is_current` 会核对本文档中的名字集合
> 与代码里的 `CATALOGUE` 完全一致——加了条目却没更新本文档，测试会红。

## 能挂的（`composition.json` 的 `mount` 数组成员）

| 名字 | 是什么 |
|---|---|
| `techniques` | 手段注册表：谁在跑、各自战绩（其他手段插件依赖它） |
| `records` | 落盘战绩：按"哪类网络"分桶，让这台机器记住（依赖 `techniques`） |
| `route-probe` | 候选来源：本机可被找到的地址（广告路径用它） |
| `udp-punch` | UDP 打洞：通用手段 |

## **不能挂的**（写了会得到一条解释性拒绝，而不是"未知插件"）

| 名字 | 为什么 |
|---|---|
| `handshake` | 认证对端不是可换能力：插件决定"往哪试"，永远不决定"对面是谁" |
| `crypto` | 会话加密不是可换能力：能换它的组成就能读它声称保护的东西 |
| `link` | 链路状态机不是可换能力：它是"已建立"这个说法有意义的前提 |
| `authorization` | 要不要经用户同意不是配置：同意路径归适配器所有，引擎够不着 |

**保证不是这份名单，而是"目录里没有它们的工厂"**：`lookup(name)` 返回 `None`，
`plugins.rs` 的测试逐个断言。名单只为了让拒绝能解释自己。

## 组成文件

位置：`%APPDATA%/NearLink/strategy/composition.json`（Windows）。

```json
{ "version": 1, "mount": ["techniques", "records", "udp-punch"] }
```

- 字段缺失 = 用内置集（目录里全部）；
- `"mount": []` = **什么都不挂**（与"没说"刻意不同）；
- 改文件后**下一次连接尝试**生效，无需重启；改动写入 `journal.jsonl`（`kind: "composed"`，
  `previous_mount` 即逆，可直接把上一份挂载集写回去）。
- 拒绝是**逐名**的：一个坏名字不会拖累其余。

## 传输是另一级（nearDesk 侧）

产品由**传输**组成，一个传输由**手段**组成。传输那一级的目录在 nearDesk 的
`src/transport_composition.rs`（`udp-punch` / `tcp-punch` / `ipv6-punch` / `webrtc` / `nearlink`），
文件是 `transport-composition.json`。两级分开是因为它们回答两个问题：
"这个会话能不能走 nearlink" 与 "走的时候先试哪条路"。
