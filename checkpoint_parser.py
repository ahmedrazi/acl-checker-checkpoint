#!/usr/bin/env python3
"""
Check Point Rule File Parser
Reads and processes Check Point rule files in different formats
"""

import ipaddress
import re
from typing import List, Dict, Set

class CheckPointRuleParser:
    """Parser for Check Point firewall rule files"""
    
    def __init__(self, rule_file_path: str = None):
        self.rule_file_path = rule_file_path
        self.rules = []
        
    def parse_rulesbase_fws(self, content: str) -> List[Dict]:
        """Parse Check Point rulesbase.fws file format"""
        rules = []
        
        # This is a simplified parser for demonstration
        # Real Check Point files are more complex
        lines = content.strip().split('\n')
        
        for line in lines:
            if line.startswith('#') or not line.strip():
                continue
            
            # Example format: rule_num|name|source|destination|service|action|track
            parts = line.split('|')
            if len(parts) >= 6:
                rule = {
                    'num': parts[0].strip(),
                    'name': parts[1].strip(),
                    'source': self._parse_network_objects(parts[2]),
                    'destination': self._parse_network_objects(parts[3]),
                    'service': parts[4].strip(),
                    'action': parts[5].strip(),
                    'track': parts[6].strip() if len(parts) > 6 else 'none'
                }
                rules.append(rule)
        
        return rules
    
    def _parse_network_objects(self, obj_string: str) -> List[str]:
        """Parse network objects from rule"""
        # Split by comma and clean up
        objects = [obj.strip() for obj in obj_string.split(',')]
        
        # Convert object names to IPs/networks
        # In real scenario, you'd look these up in objects_5_0.C
        ip_list = []
        for obj in objects:
            if obj.lower() == 'any':
                ip_list.append('0.0.0.0/0')
            elif self._is_valid_ip_or_network(obj):
                ip_list.append(obj)
            else:
                # Would normally resolve from objects database
                ip_list.append(obj)
        
        return ip_list
    
    def _is_valid_ip_or_network(self, addr: str) -> bool:
        """Check if string is valid IP or network"""
        try:
            ipaddress.ip_network(addr, strict=False)
            return True
        except ValueError:
            return False
    
    def load_from_file(self, filepath: str) -> List[Dict]:
        """Load rules from file"""
        try:
            with open(filepath, 'r') as f:
                content = f.read()
            
            # Detect file type and parse accordingly
            if 'rulesbase' in filepath or filepath.endswith('.fws'):
                self.rules = self.parse_rulesbase_fws(content)
            else:
                # Try JSON format
                import json
                self.rules = json.loads(content)
            
            return self.rules
        except FileNotFoundError:
            print(f"File not found: {filepath}")
            return []
        except Exception as e:
            print(f"Error loading file: {e}")
            return []


def create_sample_checkpoint_rulefile():
    """Create a sample Check Point rule file"""
    sample_rules = """# Check Point Firewall Rules
# Format: num|name|source|destination|service|action|track
1|Allow Internal DNS|10.0.0.0/8|8.8.8.8,8.8.4.4|domain-udp|accept|log
2|Allow Web Browsing|192.168.1.0/24|0.0.0.0/0|http,https|accept|log
3|Block Tor Exit Nodes|any|185.220.101.0/24|any|drop|alert
4|Allow SSH Admin|192.168.100.5|192.168.50.0/24|ssh|accept|log
5|Block China IP Range|any|1.0.1.0/24,1.0.2.0/24|any|drop|log
6|Allow Database|172.16.10.0/24|172.16.20.100,172.16.20.101|mysql|accept|log
7|Block Most Internet|any|0.0.0.0/0|any|drop|log
"""
    return sample_rules


if __name__ == "__main__":
    # Create sample rule file
    sample_content = create_sample_checkpoint_rulefile()
    
    # Save to file
    with open('/home/claude/checkpoint_rules.fws', 'w') as f:
        f.write(sample_content)
    
    print("✓ Created sample Check Point rule file: checkpoint_rules.fws")
    
    # Parse the file
    parser = CheckPointRuleParser()
    rules = parser.parse_rulesbase_fws(sample_content)
    
    print(f"\n✓ Parsed {len(rules)} rules")
    print("\nSample parsed rules:")
    import json
    print(json.dumps(rules[:3], indent=2))
