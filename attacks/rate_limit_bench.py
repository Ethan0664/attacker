#!/usr/bin/env python3
"""
受控 L7 HTTP 併發與限流 (Rate Limit) 驗證工具
用途：
  - 以標準 HTTP 請求與安全上限驗證 WAF 的 Rate Limiting (429/503) 與高併發延遲表現
  - 不需要 root 或 NET_RAW 權限，可在非特權 bot 容器中安全執行
"""
import argparse
import os
import statistics
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests

MAX_CONCURRENCY = 50
MAX_TOTAL_REQUESTS = 1000


def send_one(url: str, timeout: float) -> tuple[str, float]:
    start = time.perf_counter()
    try:
        resp = requests.get(
            url,
            timeout=timeout,
            allow_redirects=False,
            headers={"User-Agent": "CyberLab-RateLimit-Bench/1.0"},
        )
        label = f"HTTP {resp.status_code}"
    except requests.Timeout:
        label = "TIMEOUT"
    except requests.RequestException:
        label = "CONN_ERROR"
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return label, elapsed_ms


def percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, max(0, int(round((pct / 100.0) * (len(sorted_values) - 1)))))
    return sorted_values[idx]


def main() -> int:
    parser = argparse.ArgumentParser(description="受控 L7 HTTP 併發與限流驗證工具")
    parser.add_argument("--target", default=os.getenv("TARGET_URL", "http://172.28.0.20:8080/login.php"), help="目標完整 URL")
    parser.add_argument("--concurrency", type=int, default=10, help=f"併發執行緒數 (上限 {MAX_CONCURRENCY})")
    parser.add_argument("--total", type=int, default=100, help=f"總請求數 (上限 {MAX_TOTAL_REQUESTS})")
    parser.add_argument("--timeout", type=float, default=5.0, help="單次請求逾時秒數")
    args = parser.parse_args()

    concurrency = max(1, min(args.concurrency, MAX_CONCURRENCY))
    total = max(1, min(args.total, MAX_TOTAL_REQUESTS))
    if args.concurrency > MAX_CONCURRENCY or args.total > MAX_TOTAL_REQUESTS:
        print(f"[!] 已套用安全上限：concurrency={concurrency}, total={total}")

    print(f"[*] 目標: {args.target}")
    print(f"[*] 設定: 併發數={concurrency}, 總請求數={total}, Timeout={args.timeout}s")

    statuses: Counter[str] = Counter()
    latencies: list[float] = []

    wall_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(send_one, args.target, args.timeout) for _ in range(total)]
        for fut in as_completed(futures):
            label, ms = fut.result()
            statuses[label] += 1
            latencies.append(ms)
    wall_sec = time.perf_counter() - wall_start

    latencies.sort()
    rps = total / wall_sec if wall_sec > 0 else 0.0

    print("\n================ 併發與限流驗證結果 ================")
    print(f"總耗時 (Wall Time) : {wall_sec:.2f} 秒")
    print(f"平均吞吐量 (RPS)   : {rps:.1f} req/s")
    print("狀態碼分布         :")
    for k, v in sorted(statuses.items()):
        pct = v / total * 100.0
        print(f"  - {k:<12}: {v:>4} ({pct:>5.1f}%)")
    if latencies:
        print("延遲統計 (ms)      :")
        print(f"  - Min : {latencies[0]:.2f} ms")
        print(f"  - Avg : {statistics.mean(latencies):.2f} ms")
        print(f"  - P50 : {percentile(latencies, 50):.2f} ms")
        print(f"  - P95 : {percentile(latencies, 95):.2f} ms")
        print(f"  - Max : {latencies[-1]:.2f} ms")
    print("====================================================\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
