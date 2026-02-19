import os
import requests
import json
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()

class ThreatAlerts:
    def __init__(self):
        self.slack_webhook = os.getenv("SLACK_WEBHOOK_URL")
        self.teams_webhook = os.getenv("TEAMS_WEBHOOK_URL")
        
        if not self.slack_webhook and not self.teams_webhook:
            print("⚠️  No webhook URLs configured - alerts disabled")
            print("   Add SLACK_WEBHOOK_URL or TEAMS_WEBHOOK_URL to .env")
        else:
            if self.slack_webhook:
                print("✅ Slack alerts enabled")
            if self.teams_webhook:
                print("✅ Teams alerts enabled")
    
    def send_alert(self, title, message, severity="info", fields=None):
        """Send alert to Slack and/or Teams"""
        if not self.slack_webhook and not self.teams_webhook:
            print(f"[ALERT SKIPPED] {title}: {message[:100]}")
            return False
        
        success = False
        if self.slack_webhook:
            success = self._send_slack(title, message, severity, fields) or success
        if self.teams_webhook:
            success = self._send_teams(title, message, severity, fields) or success
        return success
    
    def _send_slack(self, title, message, severity, fields=None):
        colors = {"critical": "#FF0000", "high": "#FF8C00", "medium": "#FFD700", "low": "#36A64F", "info": "#439FE0"}
        payload = {"attachments": [{"color": colors.get(severity, "#439FE0"), "title": title, "text": message, "footer": "Container Security Intel", "ts": int(datetime.now().timestamp())}]}
        if fields:
            payload["attachments"][0]["fields"] = fields
        try:
            r = requests.post(self.slack_webhook, json=payload, headers={"Content-Type": "application/json"}, timeout=5)
            if r.status_code == 200:
                print(f"✅ Slack: {title}")
                return True
            print(f"❌ Slack failed ({r.status_code})")
            return False
        except Exception as e:
            print(f"❌ Slack error: {e}")
            return False
    
    def _send_teams(self, title, message, severity, fields=None):
        card = {"@type": "MessageCard", "@context": "https://schema.org/extensions", "themeColor": "0078D7", "summary": title, "sections": [{"activityTitle": title, "activitySubtitle": f"Severity: {severity.upper()}", "text": message, "markdown": True}]}
        if fields:
            card["sections"][0]["facts"] = [{"name": f["title"], "value": f["value"]} for f in fields]
        try:
            r = requests.post(self.teams_webhook, json=card, headers={"Content-Type": "application/json"}, timeout=5)
            if r.status_code == 200:
                print(f"✅ Teams: {title}")
                return True
            print(f"❌ Teams failed ({r.status_code})")
            return False
        except Exception as e:
            print(f"❌ Teams error: {e}")
            return False
    
    def alert_new_behaviors(self, article_title, behaviors, article_url):
        behavior_list = "\n".join([f"• {b.get('description', b.get('action', 'N/A'))}" for b in behaviors[:3]])
        fields = [{"title": "Behaviors", "value": str(len(behaviors)), "short": True}, {"title": "Environment", "value": behaviors[0].get("environment", "unknown"), "short": True}]
        message = f"**Source:** {article_title}\n\n**Behaviors:**\n{behavior_list}"
        if len(behaviors) > 3:
            message += f"\n_...and {len(behaviors) - 3} more_"
        message += f"\n\n[View Article]({article_url})"
        return self.send_alert("🔍 New Threat Behaviors Detected", message, "medium", fields)
    
    def alert_critical_cve(self, cve_id, description, score):
        if score < 9.0:
            return False
        fields = [{"title": "CVE", "value": cve_id, "short": True}, {"title": "Score", "value": f"{score} (CRITICAL)", "short": True}]
        message = f"**Description:**\n{description[:200]}...\n\n[View on NVD](https://nvd.nist.gov/vuln/detail/{cve_id})"
        return self.send_alert("🚨 Critical CVE", message, "critical", fields)
    
    def alert_container_escape(self, article_title, technique, article_url):
        message = f"**Article:** {article_title}\n**Technique:** {technique}\n\n[View Details]({article_url})"
        return self.send_alert("⚠️ Container Escape", message, "high")
    
    def alert_pipeline_complete(self, stats):
        message = f"**Articles:** {stats.get('total_articles', 0)}\n**Behaviors:** {stats.get('total_behaviors', 0)}\n**Categories:** {', '.join(stats.get('by_category', {}).keys())}"
        return self.send_alert("✅ Collection Complete", message, "info")

if __name__ == "__main__":
    alerter = ThreatAlerts()
    alerter.send_alert("Test Alert", "Testing alert integration", "info")
