#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
topology.py — 链上资金归集拓扑（TRON / BSC）
复用脚本（onchain-analysis skill），不要每次重写。

用途：给一批地址，统计它们对外转账的【归集方向】——找出多个子地址都大额转给
的那个主地址（热钱包/归集母账信号）。链上资金面分析的核心一步。

用法：
  python3 topology.py --chain tron --addresses TXa,TXb,TXc --limit 20

依赖：python3 + requests（同 outbound.py）。

输出：按"被转入总额"降序的归集目标 Top N；每个目标列出来源子地址。
"""

import argparse
import json
import sys
import time
from collections import defaultdict

try:
    import requests
except ImportError:
    print("[!] 缺少 requests，先 `pip install requests`", file=sys.stderr)
    sys.exit(2)

TRON_API = "https://api.trongrid.io"


def http_json(url, params=None, retries=4):
    for attempt in range(retries):
        try:
            r = requests.get(url, params=params, timeout=20)
            if r.status_code == 429 or r.status_code >= 500:
                raise RuntimeError(f"HTTP {r.status_code}")
            r.raise_for_status()
            return r.json()
        except Exception as e:
            if attempt == retries - 1:
                raise
            wait = (2 ** attempt) * 1.5
            print(f"  [retry {attempt+1}/{retries}] {e}; {wait:.1f}s 后重试", file=sys.stderr)
            time.sleep(wait)
    raise RuntimeError("unreachable")


def tron_transfers(address, limit):
    """取 TRON 地址最近 transfer 事件（TRC20 + 原生）。返回 [(to, amount, asset, txhash)]。"""
    rows = []
    try:
        data = http_json(f"{TRON_API}/v1/accounts/{address}/transactions/trc20",
                         params={"limit": min(limit, 200), "order_by": "block_timestamp,desc"})
    except Exception as e:
        print(f"  [topology] {address} TRC20 查询失败: {e}", file=sys.stderr)
        return rows
    for t in data.get("data", []):
        # 只看该地址发出的（from 等于本地址）。
        if t.get("from") == address:
            rows.append((t.get("to"), t.get("value"), t.get("token_info", {}).get("symbol", "TRC20"), t.get("transaction_id")))
    return rows


def main():
    ap = argparse.ArgumentParser(description="链上资金归集拓扑")
    ap.add_argument("--chain", choices=["tron", "bsc"], required=True)
    ap.add_argument("--addresses", required=True, help="逗号分隔的地址列表")
    ap.add_argument("--limit", type=int, default=20)
    a = ap.parse_args()

    addrs = [x.strip() for x in a.addresses.split(",") if x.strip()]
    if a.chain == "bsc":
        print("# BSC 拓扑：建议用 bscscan API 按地址聚合；本脚本 TRON 侧已实现。", file=sys.stderr)
    agg = defaultdict(lambda: defaultdict(float))  # to -> {asset: total}
    sources = defaultdict(list)                    # to -> [from addrs]
    for addr in addrs:
        for to, amount, asset, tx in tron_transfers(addr, a.limit):
            try:
                v = float(amount)
            except (TypeError, ValueError):
                v = 0.0
            if v > 0 and to:
                agg[to][asset] += v
                if addr not in sources[to]:
                    sources[to].append(addr)

    print(f"# 归集拓扑（{len(addrs)} 个源地址 → 归集目标）")
    ranked = sorted(agg.items(), key=lambda kv: max(kv[1].values()), reverse=True)
    for to, assets in ranked[:10]:
        total = ", ".join(f"{asset}={v:.6g}" for asset, v in assets.items())
        print(json.dumps({"to": to, "total": total,
                          "sources": sources[to]}, ensure_ascii=False))
    if not ranked:
        print("# 未发现大额归集方向（或端点未返回）")


if __name__ == "__main__":
    main()
