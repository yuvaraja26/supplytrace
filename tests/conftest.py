import sys
from pathlib import Path

# Make the package importable even when pytest is not the venv copy.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
