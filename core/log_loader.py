from pathlib import Path

class LogLoader:
    def __init__(self, log_path):
        self.log_path = Path(log_path)

    def load(self):
        if not self.log_path.exists():
            raise FileNotFoundError(f"Log not found: {self.log_path}")

        with self.log_path.open("r") as f:
            return f.readlines()
