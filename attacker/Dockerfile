FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-scapy \
    python3-requests \
    iproute2 \
    iputils-ping \
    net-tools \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# 建立非 root 一般使用者 (tester) 並設定工作目錄
RUN useradd -m -u 10001 -s /bin/bash tester && mkdir -p /home/tester/attacks && chown -R tester:tester /home/tester

USER tester
WORKDIR /home/tester/attacks

CMD ["sleep", "infinity"]
