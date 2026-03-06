from datetime import datetime

class ReportGenerator:
    def generate(self, state, analytics):
        now = datetime.now()
        return {"report_id": f"SEC-{now.strftime(chr(37)+chr(89)+chr(37)+chr(109)+chr(37)+chr(100)+chr(37)+chr(72)+chr(37)+chr(77)+chr(37)+chr(83))}", "generated_at": now.strftime("%Y-%m-%d %H:%M:%S"), "summary": {"total_events": state["total_events"], "threats_detected": state["threats_detected"], "blocked_ips": len(state["blocked_ips"]), "threat_rate": round((state["threats_detected"] / max(state["total_events"], 1)) * 100, 2)}, "top_threats": analytics.get("top_threats", []), "top_suspicious_ips": analytics.get("top_suspicious_ips", [])[:5], "threat_distribution": analytics.get("threat_distribution", {}), "recommendations": ["Enable geo-blocking", "Rate limit login endpoint", "Enable MFA", "Rotate API keys"], "compliance": {"ISO_27001": "Review Required", "GDPR": "Compliant"}}
