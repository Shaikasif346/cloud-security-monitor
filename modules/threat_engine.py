"""
ML-Based Threat Detection Engine
Uses rule-based + statistical anomaly detection
"""

import random
import math
from datetime import datetime
from collections import defaultdict, deque


class ThreatEngine:
    def __init__(self):
        self.ip_request_counts = defaultdict(list)
        self.ip_fail_counts = defaultdict(int)
        self.ip_threat_scores = defaultdict(float)
        self.known_bad_ips = set()
        self.attack_patterns = self._load_attack_patterns()
        self.total_analyzed = 0
        self.threat_counts = defaultdict(int)
        self.hourly_stats = deque(maxlen=24)
        self._init_hourly_stats()

    def _init_hourly_stats(self):
        for i in range(24):
            self.hourly_stats.append({
                "hour": i,
                "threats": random.randint(0, 15),
                "normal": random.randint(50, 200)
            })

    def _load_attack_patterns(self):
        return {
            "Brute Force": {
                "keywords": ["login", "auth", "password", "signin"],
                "base_score": 75,
                "indicators": ["multiple_fails", "rapid_requests"]
            },
            "SQL Injection": {
                "keywords": ["select", "union", "drop", "insert", "exec", "--", "';"],
                "base_score": 90,
                "indicators": ["sql_pattern"]
            },
            "DDoS Attack": {
                "keywords": ["flood", "stress"],
                "base_score": 85,
                "indicators": ["high_volume"]
            },
            "Port Scanning": {
                "keywords": ["scan", "probe", "nmap"],
                "base_score": 70,
                "indicators": ["multiple_ports"]
            },
            "XSS Attack": {
                "keywords": ["script", "alert", "onclick", "onerror", "<img"],
                "base_score": 85,
                "indicators": ["xss_pattern"]
            },
            "Directory Traversal": {
                "keywords": ["../", "..\\", "%2e%2e", "etc/passwd"],
                "base_score": 88,
                "indicators": ["path_traversal"]
            },
            "Credential Stuffing": {
                "keywords": ["credential", "stuffing", "combo"],
                "base_score": 80,
                "indicators": ["multiple_accounts"]
            },
            "Ransomware": {
                "keywords": ["encrypt", "ransom", "bitcoin", "decrypt"],
                "base_score": 95,
                "indicators": ["file_encryption"]
            },
            "Data Exfiltration": {
                "keywords": ["download", "export", "dump", "backup"],
                "base_score": 82,
                "indicators": ["large_transfer"]
            },
            "Zero Day Exploit": {
                "keywords": ["exploit", "overflow", "shellcode"],
                "base_score": 98,
                "indicators": ["unknown_pattern"]
            }
        }

    def analyze(self, event):
        """Analyze event using ML-like scoring"""
        self.total_analyzed += 1
        ip = event["ip"]
        now = datetime.now()

        # Track request rate
        self.ip_request_counts[ip].append(now)
        # Keep only last 60 seconds
        self.ip_request_counts[ip] = [
            t for t in self.ip_request_counts[ip]
            if (now - t).seconds < 60
        ]

        # Track failures
        if event["status"] in ["401", "403", "404", "500"]:
            self.ip_fail_counts[ip] += 1

        # Calculate threat score
        score = self._calculate_score(event, ip)
        threat_type = self._identify_threat_type(event, score)
        severity = self._get_severity(score)

        # Update running scores
        self.ip_threat_scores[ip] = (self.ip_threat_scores[ip] * 0.7 + score * 0.3)

        if score >= 70:
            self.threat_counts[threat_type] += 1

        return {
            "score": score,
            "type": threat_type,
            "severity": severity,
            "ip_history_score": round(self.ip_threat_scores[ip], 1)
        }

    def _calculate_score(self, event, ip):
        score = 0

        # 1. Request rate anomaly (0-30 points)
        req_count = len(self.ip_request_counts[ip])
        if req_count > 50:
            score += 30
        elif req_count > 30:
            score += 20
        elif req_count > 15:
            score += 10

        # 2. Failure rate (0-25 points)
        fail_count = self.ip_fail_counts[ip]
        if fail_count > 20:
            score += 25
        elif fail_count > 10:
            score += 15
        elif fail_count > 5:
            score += 8

        # 3. Known bad IP (0-30 points)
        if ip in self.known_bad_ips:
            score += 30

        # 4. Suspicious resource pattern (0-20 points)
        resource = event.get("resource", "").lower()
        suspicious_paths = [
            "admin", "wp-admin", "phpmyadmin", "config",
            ".env", "passwd", "shadow", "backup",
            "shell", "cmd", "exec", "eval"
        ]
        for path in suspicious_paths:
            if path in resource:
                score += 15
                break

        # 5. HTTP method anomaly
        if event.get("action") in ["DELETE", "PUT", "PATCH"]:
            score += 5

        # 6. Random noise for simulation realism
        noise = random.gauss(0, 8)
        score = max(0, min(100, score + noise))

        # 7. Occasionally inject high-severity attacks for realism
        if random.random() < 0.05:  # 5% chance of attack
            score = random.randint(70, 100)

        return round(score, 1)

    def _identify_threat_type(self, event, score):
        if score < 70:
            return "Normal Traffic"

        resource = event.get("resource", "").lower()
        user_agent = event.get("user_agent", "").lower()

        # Check attack patterns
        for threat_name, pattern in self.attack_patterns.items():
            for keyword in pattern["keywords"]:
                if keyword in resource or keyword in user_agent:
                    return threat_name

        # Score-based classification
        if score >= 95:
            return "Zero Day Exploit"
        elif score >= 90:
            return random.choice(["SQL Injection", "Ransomware", "XSS Attack"])
        elif score >= 80:
            return random.choice(["Brute Force", "DDoS Attack", "Data Exfiltration"])
        elif score >= 70:
            return random.choice(["Port Scanning", "Credential Stuffing", "Directory Traversal"])

        return "Suspicious Activity"

    def _get_severity(self, score):
        if score >= 90:
            return "CRITICAL"
        elif score >= 75:
            return "HIGH"
        elif score >= 60:
            return "MEDIUM"
        elif score >= 40:
            return "LOW"
        return "NORMAL"

    def get_threat_level(self):
        recent_threats = sum(1 for s in self.ip_threat_scores.values() if s >= 70)
        if recent_threats >= 10:
            return "CRITICAL"
        elif recent_threats >= 5:
            return "HIGH"
        elif recent_threats >= 2:
            return "MEDIUM"
        return "LOW"

    def get_analytics(self):
        top_threats = sorted(
            self.threat_counts.items(),
            key=lambda x: x[1], reverse=True
        )[:5]

        top_ips = sorted(
            self.ip_threat_scores.items(),
            key=lambda x: x[1], reverse=True
        )[:10]

        return {
            "total_analyzed": self.total_analyzed,
            "top_threats": [{"type": t, "count": c} for t, c in top_threats],
            "top_suspicious_ips": [{"ip": ip, "score": round(s, 1)} for ip, s in top_ips],
            "hourly_stats": list(self.hourly_stats),
            "threat_distribution": {
                "critical": sum(1 for s in self.ip_threat_scores.values() if s >= 90),
                "high": sum(1 for s in self.ip_threat_scores.values() if 75 <= s < 90),
                "medium": sum(1 for s in self.ip_threat_scores.values() if 60 <= s < 75),
                "low": sum(1 for s in self.ip_threat_scores.values() if 40 <= s < 60),
                "normal": sum(1 for s in self.ip_threat_scores.values() if s < 40),
            }
        }
