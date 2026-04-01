"""
generate_logs.py
────────────────
Generates realistic Apache-format server logs with injected anomalies:
  • SQL injection attempts
  • Port scanning / path traversal
  • DDoS bursts from single IPs
  • Unusual hours traffic
  • Server error spikes (5xx)
  • Large payload responses
  • Zero-day-style unusual user agents

Run:  python generate_logs.py [num_lines] [output_path]
"""

import random
import argparse
from datetime import datetime, timedelta


# ── Data pools ────────────────────────────────────────────────────────────────
NORMAL_IPS = [f"192.168.1.{i}" for i in range(1, 50)] + \
             [f"10.0.0.{i}"    for i in range(1, 30)] + \
             [f"172.16.0.{i}"  for i in range(1, 20)]

ATTACKER_IPS = [
    "45.33.32.156", "198.20.69.74", "89.248.167.131",
    "185.220.101.45", "23.129.64.131", "104.244.76.13",
]

NORMAL_PATHS = [
    "/", "/index.html", "/about", "/products", "/contact",
    "/api/v1/users", "/api/v1/products", "/api/v1/orders",
    "/static/css/main.css", "/static/js/app.js",
    "/static/images/logo.png", "/favicon.ico",
    "/login", "/register", "/dashboard", "/profile",
    "/search?q=headphones", "/cart", "/checkout",
    "/blog", "/blog/post-1", "/docs",
]

ATTACK_PATHS = [
    "/../../../etc/passwd",
    "/admin/config.php?cmd=whoami",
    "/wp-admin/admin-ajax.php",
    "/.env",
    "/api/v1/users?id=1 OR 1=1",
    "/api/v1/products?name=<script>alert(1)</script>",
    "/api/v1/orders;DROP TABLE orders--",
    "/../../../windows/system32/cmd.exe",
    "/phpmyadmin/index.php",
    "/cgi-bin/../../bin/sh",
    "/api/v1/admin?token=../../../../etc/shadow",
    "/xmlrpc.php",
    "/.git/config",
    "/backup.zip",
    "/server-status",
]

METHODS   = ["GET"] * 70 + ["POST"] * 20 + ["PUT"] * 5 + ["DELETE"] * 5
PROTOCOLS = ["HTTP/1.1"] * 90 + ["HTTP/2.0"] * 10

NORMAL_UAS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148',
    'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Gecko/20100101 Firefox/120.0',
]

ATTACK_UAS = [
    'sqlmap/1.7.8#stable (https://sqlmap.org)',
    'Nikto/2.1.6',
    'masscan/1.3 (https://github.com/robertdavidgraham/masscan)',
    'python-requests/2.28.0',
    'curl/7.68.0',
    'Go-http-client/1.1',
    '-',
    'zgrab/0.x',
]

NORMAL_STATUS  = [200]*60 + [301]*5 + [302]*5 + [304]*10 + [404]*15 + [400]*5
ATTACK_STATUS  = [400]*20 + [401]*15 + [403]*25 + [404]*20 + [500]*10 + [200]*10
ERROR_SPIKE    = [500]*50 + [502]*20 + [503]*20 + [504]*10


def _fmt_time(dt: datetime) -> str:
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def _apache_line(ip, dt, method, path, protocol, status, size, referrer, ua):
    return (
        f'{ip} - - [{_fmt_time(dt)}] '
        f'"{method} {path} {protocol}" '
        f'{status} {size} '
        f'"{referrer}" "{ua}"'
    )


def generate_logs(
    num_lines: int = 5000,
    output_path: str = "logs/sample_server.log",
    anomaly_ratio: float = 0.07,
) -> None:
    """
    Generate a log file with realistic traffic + injected anomalies.

    Anomaly types injected
    ──────────────────────
    1. SQL / XSS / path-traversal attacks        (~25% of anomalies)
    2. DDoS burst from single attacker IP        (~20%)
    3. 3am–5am unusual traffic spikes            (~15%)
    4. Server error spikes (5xx)                 (~20%)
    5. Massive response sizes (data exfiltration)  (~10%)
    6. Suspicious user agents (scanners/bots)    (~10%)
    """

    n_anomalies = int(num_lines * anomaly_ratio)
    n_normal    = num_lines - n_anomalies

    lines = []
    base_time = datetime(2024, 1, 15, 8, 0, 0)

    # ── Normal traffic ───────────────────────────────────────────────────────
    t = base_time
    for _ in range(n_normal):
        t += timedelta(seconds=random.uniform(0.1, 3.0))
        # Simulate day/night traffic curve
        hour = t.hour
        if 0 <= hour < 6:
            if random.random() < 0.85:
                t += timedelta(minutes=random.uniform(1, 5))
        lines.append(_apache_line(
            ip       = random.choice(NORMAL_IPS),
            dt       = t,
            method   = random.choice(METHODS),
            path     = random.choice(NORMAL_PATHS),
            protocol = random.choice(PROTOCOLS),
            status   = random.choice(NORMAL_STATUS),
            size     = random.randint(200, 25000),
            referrer = random.choice(["-", "https://google.com", "https://jamzon.in"]),
            ua       = random.choice(NORMAL_UAS),
        ))

    # ── Injected anomalies ───────────────────────────────────────────────────
    anom_t = base_time + timedelta(hours=random.randint(1, 20))

    # 1. Attack paths (SQL injection, path traversal, XSS)
    n1 = int(n_anomalies * 0.25)
    for _ in range(n1):
        anom_t += timedelta(seconds=random.uniform(0.05, 2.0))
        lines.append(_apache_line(
            ip       = random.choice(ATTACKER_IPS),
            dt       = anom_t,
            method   = random.choice(["GET", "POST"]),
            path     = random.choice(ATTACK_PATHS),
            protocol = "HTTP/1.1",
            status   = random.choice(ATTACK_STATUS),
            size     = random.randint(0, 500),
            referrer = "-",
            ua       = random.choice(ATTACK_UAS),
        ))

    # 2. DDoS burst — same IP hammers within 10 seconds
    n2 = int(n_anomalies * 0.20)
    ddos_ip = random.choice(ATTACKER_IPS)
    ddos_t  = base_time + timedelta(hours=random.randint(2, 18))
    for _ in range(n2):
        ddos_t += timedelta(milliseconds=random.uniform(10, 200))
        lines.append(_apache_line(
            ip       = ddos_ip,
            dt       = ddos_t,
            method   = "GET",
            path     = random.choice(NORMAL_PATHS),
            protocol = "HTTP/1.1",
            status   = random.choice([200, 429, 503]),
            size     = random.randint(100, 2000),
            referrer = "-",
            ua       = random.choice(ATTACK_UAS),
        ))

    # 3. Night-time unusual traffic (3–5am)
    n3 = int(n_anomalies * 0.15)
    night_t = base_time.replace(hour=3, minute=0, second=0)
    for _ in range(n3):
        night_t += timedelta(seconds=random.uniform(0.5, 5.0))
        lines.append(_apache_line(
            ip       = random.choice(ATTACKER_IPS + NORMAL_IPS[:5]),
            dt       = night_t,
            method   = random.choice(METHODS),
            path     = random.choice(NORMAL_PATHS + ATTACK_PATHS[:5]),
            protocol = "HTTP/1.1",
            status   = random.choice(NORMAL_STATUS),
            size     = random.randint(100, 15000),
            referrer = "-",
            ua       = random.choice(NORMAL_UAS + ATTACK_UAS),
        ))

    # 4. Server error spike (5xx)
    n4 = int(n_anomalies * 0.20)
    err_t = base_time + timedelta(hours=random.randint(5, 15))
    for _ in range(n4):
        err_t += timedelta(seconds=random.uniform(0.1, 1.0))
        lines.append(_apache_line(
            ip       = random.choice(NORMAL_IPS),
            dt       = err_t,
            method   = random.choice(METHODS),
            path     = random.choice(NORMAL_PATHS),
            protocol = "HTTP/1.1",
            status   = random.choice(ERROR_SPIKE),
            size     = random.randint(0, 500),
            referrer = "-",
            ua       = random.choice(NORMAL_UAS),
        ))

    # 5. Massive response sizes (possible data exfiltration)
    n5 = int(n_anomalies * 0.10)
    exfil_t = base_time + timedelta(hours=random.randint(10, 20))
    for _ in range(n5):
        exfil_t += timedelta(seconds=random.uniform(1, 10))
        lines.append(_apache_line(
            ip       = random.choice(ATTACKER_IPS),
            dt       = exfil_t,
            method   = "GET",
            path     = random.choice(["/api/v1/users", "/api/v1/orders", "/admin/export"]),
            protocol = "HTTP/1.1",
            status   = 200,
            size     = random.randint(5_000_000, 50_000_000),  # 5–50 MB response
            referrer = "-",
            ua       = random.choice(ATTACK_UAS),
        ))

    # 6. Scanner / bot user agents
    n6 = n_anomalies - n1 - n2 - n3 - n4 - n5
    scan_t = base_time + timedelta(hours=random.randint(1, 22))
    for _ in range(max(n6, 0)):
        scan_t += timedelta(seconds=random.uniform(0.3, 3.0))
        lines.append(_apache_line(
            ip       = random.choice(ATTACKER_IPS),
            dt       = scan_t,
            method   = "GET",
            path     = random.choice(ATTACK_PATHS),
            protocol = "HTTP/1.1",
            status   = random.choice([200, 403, 404]),
            size     = random.randint(0, 1000),
            referrer = "-",
            ua       = random.choice(ATTACK_UAS),
        ))

    # ── Sort by time & write ──────────────────────────────────────────────────
    random.shuffle(lines)
    import os
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w") as fh:
        fh.write("\n".join(lines) + "\n")

    print(f"✅ Generated {len(lines):,} log lines → {output_path}")
    print(f"   Normal:    {n_normal:,} lines")
    print(f"   Anomalies: {n_anomalies:,} lines ({anomaly_ratio*100:.0f}%)")
    print(f"   Types: attack paths, DDoS burst, night traffic,")
    print(f"          error spikes, data exfiltration, scanners")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate sample server logs")
    parser.add_argument("--lines",  type=int,   default=5000,                     help="Total number of log lines")
    parser.add_argument("--output", type=str,   default="logs/sample_server.log", help="Output file path")
    parser.add_argument("--ratio",  type=float, default=0.07,                     help="Anomaly ratio (0.0-1.0)")
    args = parser.parse_args()
    generate_logs(args.lines, args.output, args.ratio)
