import subprocess
import sys
import os

def main():
    print("=" * 70)
    print("🛡️  INTELLIGENT CYBER THREAT DETECTION SYSTEM (100% PYTHON SOC)")
    print("=" * 70)
    print("Starting Streamlit Cyber Defense Dashboard on http://localhost:8501 ...")
    print("Press Ctrl+C to terminate.")
    print("=" * 70)

    dashboard_path = os.path.join(os.path.dirname(__file__), "dashboard", "app.py")
    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        dashboard_path,
        "--server.port",
        "8501"
    ]
    subprocess.run(cmd)

if __name__ == "__main__":
    main()
