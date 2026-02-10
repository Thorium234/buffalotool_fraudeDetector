from collections import Counter
from core.rules import RULES

class Detector:
    def __init__(self, logs):
        self.logs = logs

    def detect_bruteforce(self):
        counter = Counter()

        for line in self.logs:
            if RULES["brute_force"]["indicator"] in line:
                ip = line.split()[-1]
                counter[ip] += 1

        alerts = []
        for ip, count in counter.items():
            if count >= RULES["brute_force"]["threshold"]:
                alerts.append((ip, count))

        return alerts
