"""What the workflow runs on each system: the installer as a customer has it, and on a Mac the one-file check too."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TESTS = [[sys.executable, str(HERE / "install_smoke.py"), str(HERE.parent)]]
if sys.platform == "darwin":
    TESTS.append(["bash", str(HERE.parent / "elvar-mac-check.sh")])
sys.exit(max([subprocess.run(test).returncode for test in TESTS]))
