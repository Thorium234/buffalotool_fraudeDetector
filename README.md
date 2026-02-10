# 🦬 BuffaloTool

BuffaloTool is a Python Blue Team cybersecurity tool that ingests authentication logs,
detects brute-force and other suspicious behavior using configurable rules (including
time-window thresholds), and outputs JSON alerts suitable for SIEM integration.

## Status
Early development – foundation phase

## Setup
```bash
git clone https://github.com/Thorium234/buffalotool_fraudeDetector.git
cd buffalotool_fraudeDetector
```

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

## Rule configuration
Rules are loaded at runtime from `configs/rules.json`. Each rule can be edited or extended without changing Python code.

Example rule file:
```json
{
  "rules": [
    {
      "name": "brute_force_basic",
      "indicator": "FAILED_LOGIN",
      "threshold": 5,
      "severity": "high"
    },
    {
      "name": "brute_force_windowed",
      "indicator": "FAILED_LOGIN",
      "threshold": 3,
      "window_seconds": 300,
      "severity": "critical"
    }
  ]
}
```

If you want YAML, install `pyyaml` and point the loader to a `.yml` or `.yaml` file.
