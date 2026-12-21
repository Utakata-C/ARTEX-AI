---
name: onchain-analysis
description: 目标涉及区块链链上数据（TRON/BSC/ETH 等）的资金拓扑、钱包地址、代币流转、归集/外带分析时调用。提供可复用的链上只读分析脚本（公共 RPC/公开 API），把「给定地址 → 查 outbound/归集拓扑 → 多链交叉」从每次手写 Python 变成直接调用脚本。
tags:
  class: [blockchain, onchain, wallet, tron, bsc, ethereum, fund-flow, token]
---

# Onchain Analysis（链上只读资金分析）

授权渗透中链上资金拓扑（目标 3 拿私钥/助记词/热钱包地址 → 链上资金面）是核心手段。
本技能沉淀**可复用的链上只读脚本**，避免每个意图重写 `scan_outbound.py`、扫大块窗口、被公共 RPC 限流卡死。

## 何时使用

- 已知热钱包地址/合约地址，要查它的**出账（outbound）交易与归集方向**
- 要分析某地址的**资金拓扑**（钱从哪来、往哪去、归集到哪个主地址）
- 目标私钥/助记词可解 2FA/钱包，要确认它**对应的链上余额与交易**
- 多链交叉（TRON + BSC + ETH 同地址/关联地址）

## 脚本

所有脚本在 `scripts/`，用 `python3 scripts/<name>.py` 执行（**不要每次重写**）。

| 脚本 | 功能 | 关键参数 |
|---|---|---|
| `outbound.py` | 查一个地址的 outbound 交易（转给谁、多少、token） | `--chain tron\|bsc` `--address <addr>` `--limit N` |
| `topology.py` | 从一批地址做资金归集拓扑（谁是大额归集目标） | `--chain` `--addresses a,b,c` |

### 公共 RPC / API 选择

- **TRON**：`https://api.trongrid.io`（公开 REST，`/v1/accounts/{addr}/transactions/trc20` 等）限流较松；
- **BSC**：公共 RPC `https://bsc-dataseed.binance.org`（JSON-RPC，`eth_getLogs`/`eth_getBalance`）限流较紧——批量用本地归档节点或批量 RPC 轮换；
- **多链交叉**：优先用**链上公开浏览器 API**（tronscan/bscscan）的地址标签聚合，比逐块扫 RPC 快几个数量级。

### 限流纪律

- 公共 RPC 有 rate limit：**脚本已内置退避与重试**，但不要在循环里裸调 RPC 扫全链；
- 需要扫大块窗口时，先写「目标区块范围 + 为什么」再跑，避免无限扫；
- 命中数据立即存到本意图工作目录（`cmd-output/`），并用 record_fact 写进度（已扫到 X 块、已确认 N 条交易）。

## 输出与落库

- 每条确认的 outbound/归集方向，用 record_fact 记：`地址 X 曾向地址 Y 转 N token（txhash，时间）`，带 asset/证据；
- 归集主地址（多个子地址都转给它）是高价值信号，**立即落 fact 并标注 high value**——它可能就是热钱包/归集母账；
- 链上交易是公开数据，**只读不算漏洞**；关键在「该地址是否与目标私钥/助记词/2FA 关联」。

## 铁律

- **只读**：只查公开链上数据，不做任何链上写操作；
- **不伪造**：所有地址/交易必须来自真实查询输出，evidence 引用 txhash；
- **分阶段写回**：长分析（大窗口）每批结果就 record_fact，别攒到最后一步才写。
