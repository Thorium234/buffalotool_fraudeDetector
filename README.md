# 🦬 BuffaloTool

A Python-based Blue Team cybersecurity tool focused on:
- Fraud detection
- Suspicious behavior analysis
- Defensive monitoring

## Status
Early development – foundation phase

## Setup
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
