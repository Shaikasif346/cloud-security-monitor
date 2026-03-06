"""
Cloud Security Monitor - Production Ready
"""
from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
import threading, time, random, os
from datetime import datetime
from modules.threat_engine import ThreatEngine
from modules.log_simulator import LogSimulator
from modules.report_generator import ReportGenerator
from modules.geo_tracker import GeoTracker

app = Flask(__name__)
app.config['SECRET_KEY'] = 'cloud-security-2024'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')

threat_engine = ThreatEngine()
log_simulator = LogSimulator()
report_generator = ReportGenerator()
geo_tracker = GeoTracker()

security_state = {
    "total_events": 0,
    "threats_detected": 0,
    "blocked_ips": set(),
    "active_sessions": 0,
    "alerts": [],
    "logs": [],
    "threat_map": []
}

@app.route('/')
def dashboard():
    return render_template('dashboard.html')

@app.route('/api/stats')
def get_stats():
    return jsonify({
        "total_events": security_state["total_events"],
        "threats_detected": security_state["threats_detected"],
        "blocked_ips": len(security_state["blocked_ips"]),
        "active_sessions": security_state["active_sessions"],
        "threat_level": threat_engine.get_threat_level(),
        "uptime": log_simulator.get_uptime()
    })

@app.route('/api/logs')
def get_logs():
    return jsonify(security_state["logs"][-50:])

@app.route('/api/alerts')
def get_alerts():
    return jsonify(security_state["alerts"][-20:])

@app.route('/api/threat-map')
def get_threat_map():
    return jsonify(security_state["threat_map"][-100:])

@app.route('/api/analytics')
def get_analytics():
    return jsonify(threat_engine.get_analytics())

@app.route('/api/block-ip', methods=['POST'])
def block_ip():
    data = request.get_json()
    ip = data.get('ip')
    if ip:
        security_state["blocked_ips"].add(ip)
        add_alert(f"IP {ip} manually blocked by admin", "WARNING", ip)
        return jsonify({"status": "blocked", "ip": ip})
    return jsonify({"error": "No IP provided"}), 400

@app.route('/api/report')
def generate_report():
    return jsonify(report_generator.generate(security_state, threat_engine.get_analytics()))

@app.route('/api/clear-alerts', methods=['POST'])
def clear_alerts():
    security_state["alerts"] = []
    return jsonify({"status": "cleared"})

def add_alert(message, level, ip=None):
    alert = {
        "id": len(security_state["alerts"]) + 1,
        "message": message, "level": level, "ip": ip,
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "date": datetime.now().strftime("%Y-%m-%d")
    }
    security_state["alerts"].insert(0, alert)
    if len(security_state["alerts"]) > 100:
        security_state["alerts"] = security_state["alerts"][:100]
    socketio.emit('new_alert', alert)

def add_log(log_entry):
    security_state["logs"].insert(0, log_entry)
    if len(security_state["logs"]) > 500:
        security_state["logs"] = security_state["logs"][:500]
    socketio.emit('new_log', log_entry)

def simulation_engine():
    print("Simulation engine started...")
    while True:
        try:
            event = log_simulator.generate_event()
            security_state["total_events"] += 1
            security_state["active_sessions"] = random.randint(10, 150)
            threat_result = threat_engine.analyze(event)
            log_entry = {
                "id": security_state["total_events"],
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "ip": event["ip"], "country": event["country"],
                "action": event["action"], "resource": event["resource"],
                "status": event["status"], "threat_score": threat_result["score"],
                "threat_type": threat_result["type"], "severity": threat_result["severity"],
                "user_agent": event["user_agent"], "bytes": event["bytes"]
            }
            add_log(log_entry)
            if threat_result["score"] >= 70:
                security_state["threats_detected"] += 1
                geo = geo_tracker.get_location(event["ip"])
                security_state["threat_map"].append({
                    "ip": event["ip"], "lat": geo["lat"], "lng": geo["lng"],
                    "country": event["country"], "threat_type": threat_result["type"],
                    "score": threat_result["score"], "timestamp": datetime.now().strftime("%H:%M:%S")
                })
                if threat_result["score"] >= 90:
                    add_alert(f"CRITICAL: {threat_result['type']} from {event['ip']} ({event['country']})", "CRITICAL", event["ip"])
                    if threat_result["score"] >= 95:
                        security_state["blocked_ips"].add(event["ip"])
                        add_alert(f"AUTO-BLOCKED: {event['ip']} Score:{threat_result['score']}", "BLOCKED", event["ip"])
                elif threat_result["score"] >= 80:
                    add_alert(f"HIGH: {threat_result['type']} from {event['ip']}", "HIGH", event["ip"])
                else:
                    add_alert(f"MEDIUM: Suspicious activity from {event['ip']}", "MEDIUM", event["ip"])
                socketio.emit('new_threat', {"ip": event["ip"], "type": threat_result["type"], "score": threat_result["score"], "country": event["country"]})
            socketio.emit('stats_update', {
                "total_events": security_state["total_events"],
                "threats_detected": security_state["threats_detected"],
                "blocked_ips": len(security_state["blocked_ips"]),
                "active_sessions": security_state["active_sessions"],
                "threat_level": threat_engine.get_threat_level()
            })
            time.sleep(0.3 if threat_result["score"] >= 70 else random.uniform(0.5, 2.0))
        except Exception as e:
            print(f"Error: {e}")
            time.sleep(1)

@socketio.on('connect')
def on_connect():
    emit('connected', {'status': 'Connected'})

if __name__ == '__main__':
    print("CLOUD SECURITY MONITOR - http://localhost:5000")
    sim_thread = threading.Thread(target=simulation_engine, daemon=True)
    sim_thread.start()
    port = int(os.environ.get('PORT', 5000))
    socketio.run(app, debug=False, host='0.0.0.0', port=port)
