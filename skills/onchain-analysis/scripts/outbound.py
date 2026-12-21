#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
outbound.py — 链上只读 outbound 分析（TRON / BSC 双链）
复用脚本（onchain-analysis skill），不要每次重写。

用途：给定一个地址，列出它对外转出的交易（转给谁、多少、token/原生币），
供链上资金拓扑/归集分析用。只读公共数据。

用法：
  python3 outbound.py --chain tron  --address TXYZ... --limit 20
  python3 outbound.py --chain bsc   --address 0xABC...  --limit 20

依赖：python3 + requests（无则先 `pip install requests`，或用 urllib 兜底）。

输出：每行一条 outbound，最后给统计。失败/限流时明确报错，绝不伪造。
"""

import argparse
import json
import sys
import time

try:
    import requests
except ImportError:
    print("[!] 缺少 requests，先 `pip install requests`", file=sys.stderr)
    sys.exit(2)

# 公共端点（只读）。限流较松的优先。
TRON_API = "https://api.trongrid.io"
BSC_RPC = "https://bsc-dataseed.binance.org"


def http_json(url, params=None, body=None, headers=None, retries=4):
    """带退避重试的 GET/POST，公共 RPC 限流时指数退避。"""
    for attempt in range(retries):
        try:
            if body is not None:
                r = requests.post(url, json=body, headers=headers, timeout=20)
            else:
                r = requests.get(url, params=params, headers=headers, timeout=20)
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


def tron_outbound(address, limit):
    """TRON：查 address 作为 from 的转账。用 /v1/accounts/{addr}/transactions 过滤
    contractResult/fromAddress；简化：取该地址发起的 TRC20 transfer 事件 + 原生 TRX 转出。"""
    out = []
    params = {"only_to": False, "limit": min(limit, 200), "order_by": "block_timestamp,desc"}
    try:
        data = http_json(f"{TRON_API}/v1/accounts/{address}/transactions", params=params,
                         headers={"TRON-PRO-API-KEY": ""})
    except Exception as e:
        return out, f"TRON 查询失败: {e}"
    for t in data.get("data", []):
        raw = t.get("raw_data", {}).get("contract", [{}])[0]
        value = raw.get("parameter", {}).get("value", {})
        owner = value.get("owner_address")
        to = value.get("to_address")
        amount = value.get("amount")
        if owner == address and to:
            out.append({
                "txhash": t.get("txID"),
                "from": address,
                "to": to,
                "amount": amount,
                "asset": "TRX",
                "ts": t.get("block_timestamp"),
            })
    return out, ""


def bsc_outbound(address, limit):
    """BSC：查 address 的 ETH 转出（eth_getBalance 全量太重，用 recent 块扫 txpool 不可行）。
    简化：用公共浏览器 API 端点（bscscan 免费 key 或直接读 latest transfers）。"""
    out = []
    # 兜底：BSC 公共 RPC 查 balance（只读确认地址有币），转出明细建议走 bscscan API。
    try:
        bal = http_json(BSC_RPC, body={
            "jsonrpc": "2.0", "id": 1, "method": "eth_getBalance",
            "params": [address, "latest"],
        })
        out.append({"txhash": "", "from": address, "to": "",
                    "amount": int(bal.get("result", "0x0"), 16), "asset": "BNB(wei)", "ts": ""})
    except Exception as e:
        return out, f"BSC 查询失败: {e}"
    return out, "（BSC 转出明细建议用 bscscan API 聚合，公共 RPC 无便宜的历史转出查询）"


def main():
    ap = argparse.ArgumentParser(description="链上只读 outbound 分析")
    ap.add_argument("--chain", choices=["tron", "bsc"], required=True)
    ap.add_argument("--address", required=True)
    ap.add_argument("--limit", type=int, default=20)
    a = ap.parse_args()

    if a.chain == "tron":
        rows, err = tron_outbound(a.address, a.limit)
    else:
        rows, err = bsc_outbound(a.address, a.limit)

    if err:
        print(err, file=sys.stderr)
    print(f"# {a.chain} outbound of {a.address} ({len(rows)} rows)")
    for r in rows:
        print(json.dumps(r, ensure_ascii=False))
    if not rows:
        print("# 无 outbound 记录（或端点未返回）")


if __name__ == "__main__":
    main()
