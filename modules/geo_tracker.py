"""
Geo Tracker — Maps IPs to locations for threat map
"""
import random


class GeoTracker:
    def __init__(self):
        # Simulated IP to geo mapping
        self.geo_map = {
            "192.168": {"lat": 20.5937, "lng": 78.9629, "country": "India"},
            "45.33":   {"lat": 37.7749, "lng": -122.4194, "country": "USA"},
            "104.21":  {"lat": 51.5074, "lng": -0.1278, "country": "UK"},
            "185.220": {"lat": 55.7558, "lng": 37.6173, "country": "Russia"},
            "103.21":  {"lat": 39.9042, "lng": 116.4074, "country": "China"},
            "89.248":  {"lat": 52.3702, "lng": 4.8952, "country": "Netherlands"},
            "194.165": {"lat": 35.6892, "lng": 51.3890, "country": "Iran"},
            "218.92":  {"lat": 31.2304, "lng": 121.4737, "country": "China"},
            "61.177":  {"lat": 34.0479, "lng": 108.9481, "country": "China"},
            "222.186": {"lat": 30.2741, "lng": 120.1551, "country": "China"},
            "91.108":  {"lat": 59.9343, "lng": 30.3351, "country": "Russia"},
            "149.154": {"lat": 48.8566, "lng": 2.3522, "country": "France"},
            "178.128": {"lat": 52.5200, "lng": 13.4050, "country": "Germany"},
            "10.0":    {"lat": -23.5505, "lng": -46.6333, "country": "Brazil"},
            "172.16":  {"lat": 35.6762, "lng": 139.6503, "country": "Japan"},
        }

    def get_location(self, ip):
        prefix = ".".join(ip.split(".")[:2])
        if prefix in self.geo_map:
            geo = self.geo_map[prefix].copy()
            # Add slight randomness
            geo["lat"] += random.uniform(-2, 2)
            geo["lng"] += random.uniform(-2, 2)
            return geo
        # Default random location
        return {
            "lat": random.uniform(-60, 70),
            "lng": random.uniform(-150, 150),
            "country": "Unknown"
        }


"""
Report Generator — Generates security audit reports
"""
from datetime import datetime


class ReportGenerator:
    def generate(self, state, analytics):
        now = datetime.now()
        return {
            "report_id": f"SEC-{now.strftime('%Y%m%d%H%M%S')}",
            "generated_at": now.strftime("%Y-%m-%d %H:%M:%S"),
            "summary": {
                "total_events": state["total_events"],
                "threats_detected": state["threats_detected"],
                "blocked_ips": len(state["blocked_ips"]),
                "threat_rate": round(
                    (state["threats_detected"] / max(state["total_events"], 1)) * 100, 2
                ),
            },
            "top_threats": analytics.get("top_threats", []),
            "top_suspicious_ips": analytics.get("top_suspicious_ips", [])[:5],
            "threat_distribution": analytics.get("threat_distribution", {}),
            "recommendations": [
                "Enable geo-blocking for high-risk countries",
                "Implement rate limiting on /api/login endpoint",
                "Enable multi-factor authentication for admin panel",
                "Review and rotate API keys immediately",
                "Update WAF rules to block SQL injection patterns",
                "Enable DDoS protection on load balancer",
                "Implement CAPTCHA on all login forms",
                "Review firewall rules for port 22 and 3389"
            ],
            "compliance": {
                "ISO_27001": "⚠️ Review Required",
                "GDPR": "✅ Compliant",
                "SOC2": "⚠️ Action Needed",
                "PCI_DSS": "✅ Compliant"
            }
        }
