import subprocess
import sys
import os
import time

def main():
    print("=" * 80)
    print("STARTING PHISHING DEFENSE 2.0 - AGENTIC MULTI-AGENT DEFENSE LAYER")
    print("=" * 80)
    
    base_dir = os.path.dirname(os.path.abspath(__file__))
    
    print("\n[1/2] Launching FastAPI Backend Server on http://localhost:8000...")
    backend_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"],
        cwd=base_dir
    )
    
    print("\n[2/2] Launching React Vite Frontend UI on http://localhost:3000...")
    frontend_dir = os.path.join(base_dir, "frontend")
    frontend_proc = subprocess.Popen(
        "npm run dev",
        shell=True,
        cwd=frontend_dir
    )
    
    print("\n" + "=" * 80)
    print("System active!")
    print("• Multi-Agent Defense UI : http://localhost:3000")
    print("• Backend API & Docs     : http://localhost:8000/docs")
    print("=" * 80)
    print("\nPress Ctrl+C to terminate both servers.")
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down servers...")
        backend_proc.terminate()
        frontend_proc.terminate()
        print("Shutdown complete.")

if __name__ == "__main__":
    main()
