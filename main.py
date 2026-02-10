from core.log_loader import LogLoader
from core.detector import Detector
from core.alerts import raise_alert

def banner():
    print("""
    ===============================
        BUFFALO TOOL 🦬
    Blue Team | Fraud | Defense
    ===============================
    """)

def main():
    banner()

    loader = LogLoader("logs/sample_auth.log")
    logs = loader.load()

    detector = Detector(logs)
    brute_force_alerts = detector.detect_bruteforce()

    for ip, count in brute_force_alerts:
        raise_alert("Brute Force Attack", f"IP {ip} failed {count} times")

if __name__ == "__main__":
    main()

