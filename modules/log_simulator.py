"""
Cloud Log Simulator — Generates realistic cloud infrastructure events
"""

import random
import time
from datetime import datetime


class LogSimulator:
    def __init__(self):
        self.start_time = time.time()
        self.event_count = 0

        self.ips = self._generate_ips()
        self.countries = [
            "India", "China", "Russia", "USA", "Brazil",
            "Germany", "Nigeria", "Iran", "North Korea",
            "Ukraine", "Romania", "Vietnam", "Indonesia",
            "Pakistan", "Bangladesh", "UK", "France", "Turkey"
        ]
        self.resources = [
            "/api/login", "/api/users", "/admin/panel",
            "/wp-admin/", "/phpmyadmin/", "/api/data",
            "/config/.env", "/backup/db.sql", "/api/upload",
            "/assets/js/main.js", "/api/auth/token",
            "/api/payments", "/api/admin/users",
            "/.git/config", "/etc/passwd", "/api/export",
            "/api/dashboard", "/health", "/metrics",
            "/api/v1/users", "/api/v2/auth",
            "/shell.php", "/cmd.php", "/eval.php"
        ]
        self.actions = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"]
        self.statuses = ["200", "201", "400", "401", "403", "404", "500", "503"]
        self.user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120",
            "python-requests/2.28.0",
            "curl/7.68.0",
            "Googlebot/2.1",
            "Nmap Scripting Engine",
            "sqlmap/1.7",
            "Nikto/2.1.6",
            "masscan/1.3",
            "zgrab/0.x",
            "Mozilla/5.0 (compatible; DotBot/1.1)",
            "libwww-perl/6.36",
            "Go-http-client/1.1",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/115",
            "WPScan v3.8.22",
            "Dirbuster/1.0-RC1"
        ]

    def _generate_ips(self):
        ips = []
        # Known attack IP ranges (simulated)
        ranges = [
            "192.168", "10.0", "172.16",  # Internal
            "45.33", "104.21", "185.220",  # Common attack ranges
            "103.21", "89.248", "194.165",
            "218.92", "61.177", "222.186",
            "91.108", "149.154", "178.128"
        ]
        for r in ranges:
            for _ in range(5):
                ips.append(f"{r}.{random.randint(1,254)}.{random.randint(1,254)}")
        return ips

    def generate_event(self):
        self.event_count += 1
        ip = random.choice(self.ips)
        country = random.choice(self.countries)
        action = random.choices(
            self.actions,
            weights=[40, 30, 5, 5, 5, 15]
        )[0]
        resource = random.choice(self.resources)
        status = random.choices(
            self.statuses,
            weights=[40, 10, 10, 15, 10, 8, 5, 2]
        )[0]
        user_agent = random.choice(self.user_agents)
        bytes_transferred = random.randint(100, 50000)

        return {
            "ip": ip,
            "country": country,
            "action": action,
            "resource": resource,
            "status": status,
            "user_agent": user_agent,
            "bytes": bytes_transferred,
            "timestamp": datetime.now().isoformat()
        }

    def get_uptime(self):
        elapsed = int(time.time() - self.start_time)
        hours = elapsed // 3600
        minutes = (elapsed % 3600) // 60
        seconds = elapsed % 60
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}"
