import uuid
import json
from datetime import datetime

class DetectionRuleGenerator:
    def __init__(self):
        self.falco_template = """
- rule: {rule_name}
  desc: "{description}"
  condition: >
    {condition}
  output: "{output_message} (user=%user.name process=%proc.name file=%fd.name)"
  priority: {priority}
  tags: [{tags}]
"""

        self.sigma_template = """
title: {title}
id: {rule_id}
status: experimental
description: {description}
author: Automated Threat Intelligence Pipeline
date: {date}
detection:
    selection:
{selection}
    condition: selection
fields:
    - process.name
    - process.command_line
    - user.name
level: {level}
tags:
{tags}
"""

    def behavior_to_falco_rule(self, behavior, article_title=""):
        """Convert behavioral pattern to Falco rule"""
        rule_name = self._sanitize_rule_name(behavior['action'])
        condition = self._map_behavior_to_falco_condition(behavior)

        return self.falco_template.format(
            rule_name=rule_name,
            description=behavior.get('description', 'Automated detection rule'),
            condition=condition,
            output_message=f"Suspicious behavior detected: {behavior['action']}",
            priority=self._get_priority(behavior),
            tags='container_security, automated_rule, threat_intelligence'
        )

    def behavior_to_sigma_rule(self, behavior, article_title=""):
        """Convert behavioral pattern to Sigma rule"""
        rule_id = str(uuid.uuid4())
        selection = self._map_behavior_to_sigma_selection(behavior)

        return self.sigma_template.format(
            title=f"Container {behavior['action']}",
            rule_id=rule_id,
            description=behavior.get('description', 'Automated detection rule'),
            date=datetime.now().strftime('%Y/%m/%d'),
            selection=selection,
            level=self._get_sigma_level(behavior),
            tags='    - attack.t1611  # Container Escape\n    - attack.discovery'
        )

    def _sanitize_rule_name(self, action):
        """Convert action to valid rule name"""
        sanitized = action.replace(' ', '_').replace('-', '_').lower()
        sanitized = ''.join(c for c in sanitized if c.isalnum() or c == '_')
        return f"detect_{sanitized}"

    def _map_behavior_to_falco_condition(self, behavior):
        """Map behavior description to Falco condition"""
        action = behavior['action'].lower()
        environment = behavior.get('environment', 'container').lower()

        # Base condition for container context
        base_condition = "spawned_process and container"

        # Map specific behaviors to conditions
        if any(word in action for word in ['escape', 'breakout', 'mount']):
            return f"{base_condition} and (proc.name in (mount, umount, unshare, nsenter, chroot))"
        elif any(word in action for word in ['privilege', 'escalation', 'sudo']):
            return f"{base_condition} and (proc.name in (sudo, su, chmod, chown) or proc.args contains 'setuid')"
        elif any(word in action for word in ['file', 'modif', 'write']):
            return f"{base_condition} and open_write and fd.typechar=f and fd.name startswith /etc"
        elif any(word in action for word in ['network', 'connect', 'socket']):
            return f"{base_condition} and evt.type=connect and fd.type=ipv4"
        elif any(word in action for word in ['process', 'exec', 'shell']):
            return f"{base_condition} and proc.name in (sh, bash, dash, zsh, csh, ksh)"
        elif any(word in action for word in ['injection', 'code']):
            return f"{base_condition} and (proc.args contains 'eval' or proc.args contains 'exec')"
        elif any(word in action for word in ['data', 'exfil', 'leak']):
            return f"{base_condition} and (proc.name in (wget, curl, nc, netcat) or proc.args contains 'http')"
        else:
            # Generic suspicious activity
            return f"{base_condition} and (proc.name in (wget, curl, nc, netcat) or proc.args contains 'http')"

    def _map_behavior_to_sigma_selection(self, behavior):
        """Map behavior to Sigma selection criteria"""
        action = behavior['action'].lower()

        if any(word in action for word in ['escape', 'breakout', 'mount']):
            return """        process.name|contains:
            - 'mount'
            - 'umount'
            - 'unshare'
            - 'nsenter'
            - 'chroot'"""
        elif any(word in action for word in ['privilege', 'escalation']):
            return """        process.name|contains:
            - 'sudo'
            - 'su'
            - 'chmod'
            - 'chown'"""
        elif any(word in action for word in ['injection', 'code']):
            return """        process.command_line|contains:
            - 'eval'
            - 'exec'
            - 'python -c'
            - 'bash -c'"""
        elif any(word in action for word in ['network', 'data', 'exfil']):
            return """        process.name|contains:
            - 'wget'
            - 'curl'
            - 'nc'
            - 'netcat'"""
        else:
            return """        process.name|contains:
            - 'sh'
            - 'bash'
            - 'wget'
            - 'curl'"""

    def _get_priority(self, behavior):
        """Determine Falco rule priority"""
        action = behavior['action'].lower()
        if any(word in action for word in ['escape', 'privilege', 'critical']):
            return 'WARNING'
        elif any(word in action for word in ['injection', 'exploit', 'attack']):
            return 'WARNING'
        else:
            return 'NOTICE'

    def _get_sigma_level(self, behavior):
        """Determine Sigma rule level"""
        action = behavior['action'].lower()
        if any(word in action for word in ['escape', 'privilege', 'critical']):
            return 'high'
        elif any(word in action for word in ['injection', 'exploit', 'attack']):
            return 'high'
        else:
            return 'medium'

    def generate_rules_from_behaviors(self, behaviors, article_title=""):
        """Generate both Falco and Sigma rules from a list of behaviors"""
        rules = []

        for behavior in behaviors:
            falco_rule = self.behavior_to_falco_rule(behavior, article_title)
            sigma_rule = self.behavior_to_sigma_rule(behavior, article_title)

            rules.append({
                'behavior': behavior,
                'falco_rule': falco_rule,
                'sigma_rule': sigma_rule
            })

        return rules

# Test the rule generator
if __name__ == "__main__":
    generator = DetectionRuleGenerator()

    # Test behaviors from your pipeline
    test_behaviors = [
        {
            'action': 'container escape attempt',
            'description': 'Attacker uses mount syscall to escape container isolation',
            'environment': 'container'
        },
        {
            'action': 'INJECTION',
            'description': 'Adding arbitrary data to the chat context through an untrusted vector, enabling prompt injection attacks',
            'environment': 'container'
        },
        {
            'action': 'privilege escalation',
            'description': 'Attacker escalates privileges using sudo or setuid programs',
            'environment': 'container'
        }
    ]

    print("="*60)
    print("DETECTION RULE GENERATION DEMO")
    print("="*60)

    for i, behavior in enumerate(test_behaviors, 1):
        print(f"\n{'='*20} BEHAVIOR {i} {'='*20}")
        print(f"Action: {behavior['action']}")
        print(f"Description: {behavior['description']}")

        print(f"\n--- FALCO RULE ---")
        print(generator.behavior_to_falco_rule(behavior))

        print(f"\n--- SIGMA RULE ---")
        print(generator.behavior_to_sigma_rule(behavior))

    print("\n" + "="*60)
    print("BATCH RULE GENERATION TEST")
    print("="*60)

    all_rules = generator.generate_rules_from_behaviors(test_behaviors)
    print(f"Generated {len(all_rules)} rule sets from {len(test_behaviors)} behaviors")

    for i, rule_set in enumerate(all_rules, 1):
        print(f"\nRule Set {i}: {rule_set['behavior']['action']}")
        print(f"  - Falco rule: {len(rule_set['falco_rule'])} characters")
        print(f"  - Sigma rule: {len(rule_set['sigma_rule'])} characters")