"""Train/evaluate the deterministic synthetic intent model and print its model card."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.features import get_classifier

if __name__ == "__main__":
    print(json.dumps(get_classifier().metrics, indent=2))
