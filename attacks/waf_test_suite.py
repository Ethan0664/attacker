#!/usr/bin/env python3
"""
L7 WAF 規則驗證與誤報率評估套件 (WAF Test Suite)
特點：
  - 測資與程式碼分離 (讀取 test_cases.json)，方便團隊維護與擴充
  - 支援單一目標 URL 覆寫 (--target-url)，無縫對接組員的 WAF
  - 自動計算各分類攔截率 (Detection Rate)、誤報率 (False Positive Rate) 與平均延遲
  - 支援輸出 JSON 報表 (--output /tmp/waf_report.json)
"""
import argparse
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path
import requests

BLOCK_STATUS_CODES = {403, 406, 429, 444}


def load_cases(cases_path: Path, category_filter: str | None) -> list[dict]:
    with cases_path.open("r", encoding="utf-8") as f:
        cases = json.load(f)
    if category_filter:
        wanted = {c.strip().lower() for c in category_filter.split(",") if c.strip()}
        cases = [c for c in cases if c.get("category", "").lower() in wanted]
    return cases


def resolve_base_url(case_target: str, args: argparse.Namespace) -> str:
    if args.target_url:
        return args.target_url.rstrip("/")
    if case_target == "juiceshop":
        return args.juiceshop_url.rstrip("/")
    return args.dvwa_url.rstrip("/")


def run_case(session: requests.Session, case: dict, base_url: str, timeout: float) -> dict:
    method = case.get("method", "GET").upper()
    url = f"{base_url}{case['path']}"
    params = case.get("params")
    data = case.get("data")
    json_body = case.get("json")
    headers = case.get("headers") or {"User-Agent": "CyberLab-WAF-Tester/1.0"}
    expected = case.get("expected", "block")

    start = time.perf_counter()
    status_code = None
    error_msg = None
    try:
        resp = session.request(
            method=method,
            url=url,
            params=params,
            data=data,
            json=json_body,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
        )
        status_code = resp.status_code
    except requests.RequestException as exc:
        error_msg = str(exc)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    if error_msg:
        actual = "error"
        passed = False
    else:
        actual = "block" if status_code in BLOCK_STATUS_CODES else "allow"
        passed = actual == expected

    return {
        "id": case["id"],
        "category": case["category"],
        "name": case["name"],
        "url": url,
        "method": method,
        "expected": expected,
        "actual": actual,
        "status_code": status_code,
        "latency_ms": round(elapsed_ms, 2),
        "passed": passed,
        "error": error_msg,
    }


def print_summary(results: list[dict]) -> None:
    by_cat: dict[str, list[dict]] = defaultdict(list)
    for r in results:
        by_cat[r["category"]].append(r)

    print("\n" + "=" * 78)
    print(f"{'分類 (Category)':<14} {'總數':>6} {'通過(PASS)':>10} {'攔截數':>8} {'放行數':>8} {'平均延遲(ms)':>14}")
    print("-" * 78)
    for cat, items in by_cat.items():
        total = len(items)
        passed = sum(1 for i in items if i["passed"])
        blocked = sum(1 for i in items if i["actual"] == "block")
        allowed = sum(1 for i in items if i["actual"] == "allow")
        avg_ms = sum(i["latency_ms"] for i in items) / total if total else 0.0
        print(f"{cat:<14} {total:>6} {passed:>10} {blocked:>8} {allowed:>8} {avg_ms:>14.2f}")
    print("=" * 78)

    attack_cases = [r for r in results if r["expected"] == "block"]
    benign_cases = [r for r in results if r["expected"] == "allow"]

    if attack_cases:
        det_rate = sum(1 for r in attack_cases if r["actual"] == "block") / len(attack_cases) * 100
        print(f"[+] 攻擊規則攔截率 (Detection Rate)      : {det_rate:.1f}% ({sum(1 for r in attack_cases if r['actual'] == 'block')}/{len(attack_cases)})")
    if benign_cases:
        fp_rate = sum(1 for r in benign_cases if r["actual"] == "block") / len(benign_cases) * 100
        print(f"[+] 正常流量誤報率 (False Positive Rate) : {fp_rate:.1f}% ({sum(1 for r in benign_cases if r['actual'] == 'block')}/{len(benign_cases)})")

    overall_pass = sum(1 for r in results if r["passed"])
    print(f"[+] 整體測試通過率 (Overall Pass)        : {overall_pass}/{len(results)}\n")


def main() -> int:
    default_cases = Path(__file__).resolve().parent / "test_cases.json"
    parser = argparse.ArgumentParser(description="L7 WAF 規則驗證與誤報率評估套件")
    parser.add_argument("--dvwa-url", default=os.getenv("DVWA_WAF_URL", "http://172.28.0.20:8080"), help="DVWA WAF URL")
    parser.add_argument("--juiceshop-url", default=os.getenv("JUICESHOP_WAF_URL", "http://172.28.0.20:8081"), help="Juice Shop WAF URL")
    parser.add_argument("--target-url", default=os.getenv("TARGET_WAF_URL"), help="覆寫所有測資指向單一 WAF URL (對接組員 WAF 用)")
    parser.add_argument("--cases", type=Path, default=default_cases, help="測資 JSON 檔路徑")
    parser.add_argument("--category", help="只跑特定分類，逗號分隔 (例如: sqli,xss,benign)")
    parser.add_argument("--timeout", type=float, default=5.0, help="單次請求逾時秒數")
    parser.add_argument("--output", type=Path, help="輸出 JSON 報表路徑 (例如: /tmp/waf_report.json)")
    args = parser.parse_args()

    cases = load_cases(args.cases, args.category)
    if not cases:
        print("[-] 找不到符合條件的測資。", file=sys.stderr)
        return 1

    print(f"[*] 載入 {len(cases)} 筆測資，開始驗證 WAF...")
    results = []
    with requests.Session() as session:
        for case in cases:
            base_url = resolve_base_url(case.get("target", "dvwa"), args)
            res = run_case(session, case, base_url, args.timeout)
            results.append(res)
            tag = "PASS" if res["passed"] else "FAIL"
            code_str = f"HTTP {res['status_code']}" if res["status_code"] is not None else f"ERR: {res['error']}"
            print(f"  [{tag}] {res['id']:<9} ({res['category']:<8}) -> {code_str:<10} | {res['latency_ms']:>6.2f} ms | {res['name']}")

    print_summary(results)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", encoding="utf-8") as f:
            json.dump({"results": results}, f, ensure_ascii=False, indent=2)
        print(f"[*] 報表已儲存至: {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
