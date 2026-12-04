#!/usr/bin/env python3
"""
範例 1：標準 TCP 連線探測工具 (無需 Raw Socket 權限，非 root 使用者可安全執行)
使用標準作業系統 TCP Socket 驗證目標 WAF 連接埠是否正常開放並完成三向交握。
"""
import argparse
import socket
import time


def verify_tcp_handshake(target_ip: str, target_port: int):
    print(f"[*] 嘗試與 {target_ip}:{target_port} 建立標準 TCP 連線...")
    start = time.time()
    try:
        with socket.create_connection((target_ip, target_port), timeout=3) as sock:
            elapsed = (time.time() - start) * 1000
            local_addr = sock.getsockname()
            print(f"[+] TCP 三向交握成功！本機端點 {local_addr} -> 目標 {target_ip}:{target_port} (耗時 {elapsed:.2f} ms)")
    except OSError as e:
        print(f"[-] TCP 連線失敗: {e}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="標準 TCP 連線驗證工具")
    parser.add_argument("--target", default="172.28.0.20", help="目標 IP (預設 WAF: 172.28.0.20)")
    parser.add_argument("--port", type=int, default=8080, help="目標 Port (8080=DVWA, 8081=JuiceShop)")
    args = parser.parse_args()

    verify_tcp_handshake(args.target, args.port)
