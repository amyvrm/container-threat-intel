import schedule
import time
import subprocess
import os
from datetime import datetime
from pathlib import Path

# Get the directory where this script is located
SCRIPT_DIR = Path(__file__).parent.resolve()
PIPELINE_SCRIPT = SCRIPT_DIR / "agent_pipeline.py"
CVE_COLLECTOR_SCRIPT = SCRIPT_DIR / "cve_collector.py"

def run_pipeline():
    """Run the main intelligence collection pipeline"""
    print(f"\n{'='*60}")
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Running scheduled intelligence collection...")
    print(f"{'='*60}\n")
    
    try:
        result = subprocess.run(
            ["python3", str(PIPELINE_SCRIPT)],
            cwd=str(SCRIPT_DIR),
            capture_output=True,
            text=True,
            timeout=600  # 10 minute timeout
        )
        
        if result.returncode == 0:
            print("✅ Pipeline completed successfully")
            # Print last 20 lines of output
            lines = result.stdout.split('\n')
            print('\n'.join(lines[-20:]))
        else:
            print(f"❌ Pipeline failed with exit code {result.returncode}")
            print("Error output:", result.stderr[-500:])
    
    except subprocess.TimeoutExpired:
        print("⏱️  Pipeline timed out after 10 minutes")
    except Exception as e:
        print(f"❌ Error running pipeline: {e}")

def run_cve_check():
    """Run CVE collection"""
    print(f"\n{'='*60}")
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Running scheduled CVE check...")
    print(f"{'='*60}\n")
    
    try:
        result = subprocess.run(
            ["python3", str(CVE_COLLECTOR_SCRIPT)],
            cwd=str(SCRIPT_DIR),
            capture_output=True,
            text=True,
            timeout=300  # 5 minute timeout
        )
        
        if result.returncode == 0:
            print("✅ CVE check completed")
            lines = result.stdout.split('\n')
            print('\n'.join(lines[-10:]))
        else:
            print(f"❌ CVE check failed: {result.stderr[-200:]}")
    
    except subprocess.TimeoutExpired:
        print("⏱️  CVE check timed out")
    except Exception as e:
        print(f"❌ Error running CVE check: {e}")

def setup_schedule():
    """Configure the schedule"""
    
    # Run intelligence collection every 6 hours
    schedule.every(6).hours.do(run_pipeline)
    
    # Run CVE check daily at 9 AM
    schedule.every().day.at("09:00").do(run_cve_check)
    
    # Optional: Run pipeline immediately on startup
    # run_pipeline()
    
    print("📅 Scheduler configured:")
    print("  - Intelligence Collection: Every 6 hours")
    print("  - CVE Check: Daily at 09:00")
    print("\nScheduler is running. Press Ctrl+C to stop.\n")

def main():
    """Main scheduler loop"""
    setup_schedule()
    
    try:
        while True:
            schedule.run_pending()
            time.sleep(60)  # Check every minute
    except KeyboardInterrupt:
        print("\n\n👋 Scheduler stopped by user")

if __name__ == "__main__":
    main()
