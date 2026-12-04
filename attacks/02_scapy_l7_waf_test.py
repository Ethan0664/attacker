#!/usr/bin/env python3
"""
範例 2：標準 L7 WAF 防護規則驗證工具 (同時支援 DVWA 與 OWASP Juice Shop)
使用標準 HTTP 客戶端 (requests) 完整處理 TCP 狀態與多封包回應，
精準驗證 WAF (172.28.0.20) 對於正常流量與 SQLi / XSS 攻擊流量的攔截效果。
"""
import argparse
import requests


def run_test(name: str, url: str, params: dict = None, headers: dict = None):
    print(f"[*] 測試項目: {name}")
    print(f"    目標網址: {url} | 參數: {params}")
    try:
        resp = requests.get(url, params=params, headers=headers, timeout=5, allow_redirects=False)
        status = resp.status_code
        if status == 403:
            print(f"    -> [WAF 攔截成功] HTTP {status} Forbidden")
        elif status in (200, 301, 302):
            print(f"    -> [請求放行通過] HTTP {status} (Content-Length: {len(resp.content)} bytes)")
        else:
            print(f"    -> [其他狀態碼] HTTP {status}")
    except requests.RequestException as e:
        print(f"    -> [連線失敗] {e}")
    print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="L7 WAF 規則驗證腳本 (DVWA & Juice Shop)")
    parser.add_argument("--waf-ip", default="172.28.0.20", help="WAF IP 位址 (預設: 172.28.0.20)")
    args = parser.parse_args()

    dvwa_base = f"http://{args.waf_ip}:8080"
    juiceshop_base = f"http://{args.waf_ip}:8081"

    print("====================================================")
    print(" 1. 驗證 WAF 對 DVWA (Port 8080) 的防護效果")
    print("====================================================")
    run_test("DVWA 正常首頁存取", f"{dvwa_base}/login.php")
    run_test(
        "DVWA SQL Injection 攻擊測試",
        f"{dvwa_base}/vulnerabilities/sqli/",
        params={"id": "1' OR '1'='1", "Submit": "Submit"},
    )
    run_test(
        "DVWA XSS 跨站腳本攻擊測試",
        f"{dvwa_base}/vulnerabilities/xss_r/",
        params={"name": "<script>alert(document.cookie)</script>"},
    )

    print("====================================================")
    print(" 2. 驗證 WAF 對 Juice Shop (Port 8081) 的防護效果")
    print("====================================================")
    run_test("Juice Shop 正常產品搜尋 API", f"{juiceshop_base}/rest/products/search", params={"q": "apple"})
    run_test(
        "Juice Shop SQL Injection API 攻擊測試",
        f"{juiceshop_base}/rest/products/search",
        params={"q": "apple')) UNION SELECT 1,2,3,4,5,6,7,8,9--"},
    )
