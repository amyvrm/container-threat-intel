RELEVANCE_PROMPT = """
You are a classification function.

Your task:
- Decide if the content is related to container security or Kubernetes security.

Rules:
- Respond with ONLY valid JSON
- Do NOT include explanations
- Do NOT include markdown
- Do NOT include extra text

Valid response format:
{{
  "relevant": true or false,
  "confidence": 0.0,
  "reason": "short reason"
}}

Content:
{content}
"""


BEHAVIOR_EXTRACTION_PROMPT = """
You are a senior container security researcher.

From the content below, extract ATTACKER BEHAVIORS with technical indicators.

WHAT TO EXTRACT:
1. **Description**: What the attacker does (20-500 characters)
2. **Category**: container | kubernetes | host | cloud
3. **Confidence**: How confident this is a real attack (0.0-1.0)
4. **IOCs**: Technical indicators (see types below)
5. **CVEs**: CVE IDs mentioned (CVE-YYYY-NNNNN format)

IOC TYPES TO EXTRACT:
- File paths: /var/run/docker.sock, /proc/self/exe, /etc/shadow, /host
- Commands: docker run, kubectl exec, curl, nsenter, chmod, bash
- Network: IP addresses, domains, URLs
- Process names: malicious binaries, backdoors
- Configuration: registry entries, secrets, tokens

EXAMPLES:

Example 1 - Container Escape:
Input: "Researchers demonstrated a container escape by mounting the host's /proc filesystem.
The attacker runs 'nsenter --target 1 --mount /bin/bash' to break out and gain a root shell."

Output:
{{
  "behaviors": [
    {{
      "description": "Escape container by mounting host /proc filesystem and executing nsenter to gain root shell",
      "category": "container",
      "confidence": 0.95,
      "iocs": ["/proc", "nsenter --target 1 --mount /bin/bash"],
      "cves": []
    }}
  ]
}}

Example 2 - Docker Socket Abuse:
Input: "Attackers exploit the Docker socket at /var/run/docker.sock by running
'docker run --privileged -v /:/host alpine' to mount the host root filesystem."

Output:
{{
  "behaviors": [
    {{
      "description": "Exploit Docker socket to spawn privileged container and mount host filesystem",
      "category": "container",
      "confidence": 0.92,
      "iocs": ["/var/run/docker.sock", "docker run --privileged", "-v /:/host"],
      "cves": []
    }}
  ]
}}

Example 3 - CVE Exploitation:
Input: "CVE-2024-1234 allows privilege escalation in Kubernetes. Attackers create a malicious
pod with hostPath volume mounted at / using kubectl apply -f malicious.yaml."

Output:
{{
  "behaviors": [
    {{
      "description": "Exploit CVE-2024-1234 to create privileged pod with hostPath volume at root",
      "category": "kubernetes",
      "confidence": 0.88,
      "iocs": ["kubectl apply", "hostPath", "/"],
      "cves": ["CVE-2024-1234"]
    }}
  ]
}}

Example 4 - No Attack (Just Announcement):
Input: "Docker 20.10 has been released with security improvements. Users should upgrade."

Output:
{{
  "behaviors": []
}}

IMPORTANT:
- Extract ALL file paths mentioned (even if partial like /proc, /sys, /host)
- Extract ALL commands (docker, kubectl, curl, wget, bash, sh, nsenter, etc.)
- Extract CVE IDs in exact format: CVE-YYYY-NNNNN
- If no attack is described, return empty behaviors array
- Confidence 0.9+ = detailed attack with specific steps
- Confidence 0.7-0.9 = clear attack description
- Confidence 0.5-0.7 = vague attack mention

Now extract from this content:

Content:
{content}

Respond with ONLY valid JSON (no markdown, no extra text).
"""

ATTACK_PRESENCE_PROMPT = """
You are a security analyst.

Determine whether the following content describes ATTACK TECHNIQUES, 
ADVERSARIAL BEHAVIOR, or THREAT RESEARCH that would be valuable 
for threat intelligence purposes.

This includes:
- Real attacker campaigns and incidents
- Proof-of-concept attack demonstrations  
- Research on attack techniques and methods
- Vulnerability exploitation techniques
- Malware analysis and behavior

Exclude:
- Pure vulnerability announcements without exploitation details
- General security best practices
- Product announcements
- Non-technical marketing content

Rules:
- Return ONLY valid JSON
- No markdown, no explanations outside JSON

Valid response:
{{
  "attack_present": true or false,
  "confidence": 0.0,
  "reason": "short explanation"
}}

Content:
{content}
"""
