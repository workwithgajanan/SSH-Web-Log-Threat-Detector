import re
import json
import time
import requests
from collections import Counter
from datetime import datetime

# --- CONFIGURATION ---
LOG_FILE = "sample_auth.log"
REPORT_FILE = "security_alerts.json"
FAILED_THRESHOLD = 3


TELEGRAM_BOT_TOKEN = ""  # उदा. "123456789:ABCdefGHIjklMNOpqrSTUvwxYZ"
TELEGRAM_CHAT_ID = ""    # उदा. "987654321"

# --- REGEX PATTERNS ---
SSH_FAILED_PATTERN = re.compile(r"Failed password for .* from (\d+\.\d+\.\d+\.\d+)")
WEB_ATTACK_PATTERN = re.compile(r"(\d+\.\d+\.\d+\.\d+) - - \".*(OR '1'='1|\.\./\.\./|/admin).*\"")

def get_ip_location(ip):
    """दोन वेगवेगळ्या फ्री API वापरून हॅकरचा देश, शहर आणि ISP शोधते"""
    # १. पहिला प्रयत्न: ipwho.is
    try:
        url1 = "https://ipwho.is/" + ip
        res = requests.get(url1, timeout=8).json()
        if res.get("success"):
            isp = res.get("connection", {}).get("isp", "Unknown ISP")
            return f"{res.get('city')}, {res.get('country')} ({isp})"
    except Exception:
        pass

    # २. दुसरा प्रयत्न (बॅकअप): ip-api.com
    try:
        url2 = "http://ip-api.com/json/" + ip
        res = requests.get(url2, timeout=8).json()
        if res.get("status") == "success":
            return f"{res.get('city')}, {res.get('country')} ({res.get('isp')})"
    except Exception as e:
        print(f"[DEBUG] API Error for {ip}: {e}")

    return "Unknown Location"



def send_telegram_alert(message):
    """टेलिग्रामवर इन्स्टंट अलर्ट पाठवते"""
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return  # टोकन टाकलेले नसेल तर स्किप करा
    url = f"https://telegram.org{TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        requests.post(url, data={"chat_id": TELEGRAM_CHAT_ID, "text": message}, timeout=3)
    except Exception as e:
        print(f"[ERROR] Telegram alert failed: {e}")

def save_alert(alert_data):
    """नवीन अलर्ट JSON फाईलमध्ये जोडते"""
    try:
        with open(REPORT_FILE, "r") as f:
            alerts = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        alerts = []

    alerts.append(alert_data)
    with open(REPORT_FILE, "w") as f:
        json.dump(alerts, f, indent=4)

def trigger_alert(attack_type, ip, details):
    """अलर्ट स्क्रीनवर दाखवते, सेव्ह करते आणि टेलिग्रामवर पाठवते"""
    location = get_ip_location(ip)
    alert = {
        "timestamp": datetime.now().isoformat(),
        "severity": "HIGH",
        "attack_type": attack_type,
        "source_ip": ip,
        "location": location,
        "details": details
    }
    
    msg = (
        f"🚨 [SECURITY ALERT] {attack_type}\n"
        f"IP: {ip}\n"
        f"Location: {location}\n"
        f"Details: {details}"
    )
    print("\n" + msg)
    save_alert(alert)
    send_telegram_alert(msg)

def monitor_logs_realtime(file_path):
    """लाईव्ह लॉग फाईल २४ तास मॉनिटर करते"""
    print(f"🛡️ Mini-SIEM Active! Monitoring '{file_path}' in real-time... (Press Ctrl+C to stop)")
    failed_ips = Counter()
    alerted_ssh_ips = set()

    with open(file_path, "r") as file:
        # फाईलच्या सुरुवातीपासून शेवटपर्यंत वाचणे
        while True:
            line = file.readline()
            if not line:
                # नवीन ओळ नसेल तर १ सेकंद थांबा (Real-time tailing)
                time.sleep(1)
                continue

            # १. SSH Brute-Force तपासणी
            ssh_match = SSH_FAILED_PATTERN.search(line)
            if ssh_match:
                ip = ssh_match.group(1)
                failed_ips[ip] += 1
                if failed_ips[ip] > FAILED_THRESHOLD and ip not in alerted_ssh_ips:
                    alerted_ssh_ips.add(ip)
                    trigger_alert("SSH Brute-Force Attack", ip, f"{failed_ips[ip]} failed login attempts")

            # २. Web Attack (SQLi / Directory Traversal) तपासणी
            web_match = WEB_ATTACK_PATTERN.search(line)
            if web_match:
                ip = web_match.group(1)
                attack_signature = web_match.group(2)
                trigger_alert("Web Application Attack", ip, f"Malicious payload detected: {attack_signature}")

if __name__ == "__main__":
    try:
        monitor_logs_realtime(LOG_FILE)
    except KeyboardInterrupt:
        print("\n🛑 Monitoring stopped safely.")
