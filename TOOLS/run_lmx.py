"""Run a local tool and preserve its exit status."""
import argparse
from pathlib import Path
import subprocess
import sys


def run_agent(script_name):
    script_path = Path(__file__).resolve().parent / script_name
    if not script_path.is_file():
        print(f"Script not found: {script_name}", file=sys.stderr)
        return 2
    try:
        result = subprocess.run([sys.executable, str(script_path)], timeout=600)
    except subprocess.TimeoutExpired:
        print(f"{script_name} timed out after 10 minutes", file=sys.stderr)
        return 124
    except OSError as exc:
        print(f"Could not launch {script_name}: {exc}", file=sys.stderr)
        return 1
    if result.returncode < 0:
        return 128 - result.returncode
    return result.returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("script", help="Python script relative to TOOLS")
    sys.exit(run_agent(parser.parse_args().script))
