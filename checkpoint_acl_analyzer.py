#!/usr/bin/env python3
"""
Check Point ACL Analyzer
Parses Check Point firewall rules and summarizes IP addresses into /24 networks
"""

import ipaddress
from collections import defaultdict
import json

class CheckPointACLAnalyzer:
    def __init__(self):
        self.source_networks = defaultdict(set)
        self.destination_networks = defaultdict(set)
        self.summarized_sources = []
        self.summarized_destinations = []
        
    def parse_checkpoint_rule(self, rule):
        """Parse a single Check Point rule"""
        sources = rule.get('source', [])
        destinations = rule.get('destination', [])
        action = rule.get('action', 'drop')
        
        return {
            'sources': sources,
            'destinations': destinations,
            'action': action
        }
    
    def ip_to_network_24(self, ip_str):
        """Convert IP address to /24 network"""
        try:
            ip = ipaddress.ip_address(ip_str)
            # Create /24 network from the IP
            network = ipaddress.ip_network(f"{ip}/24", strict=False)
            return str(network)
        except ValueError:
            # Already a network
            try:
                network = ipaddress.ip_network(ip_str, strict=False)
                # Summarize to /24 if it's smaller
                if network.prefixlen > 24:
                    network = ipaddress.ip_network(f"{network.network_address}/24", strict=False)
                return str(network)
            except ValueError:
                return None
    
    def summarize_to_24(self, ip_list):
        """Summarize a list of IPs/networks into /24 blocks"""
        network_dict = defaultdict(set)
        
        for ip_str in ip_list:
            network_24 = self.ip_to_network_24(ip_str)
            if network_24:
                network_dict[network_24].add(ip_str)
        
        return network_dict
    
    def analyze_rules(self, rules):
        """Analyze all Check Point rules"""
        all_sources = []
        all_destinations = []
        
        for rule in rules:
            parsed = self.parse_checkpoint_rule(rule)
            all_sources.extend(parsed['sources'])
            all_destinations.extend(parsed['destinations'])
        
        # Summarize to /24
        self.source_networks = self.summarize_to_24(all_sources)
        self.destination_networks = self.summarize_to_24(all_destinations)
        
        self.summarized_sources = sorted(self.source_networks.keys())
        self.summarized_destinations = sorted(self.destination_networks.keys())
        
        return {
            'source_summary': self.summarized_sources,
            'destination_summary': self.summarized_destinations,
            'source_details': dict(self.source_networks),
            'destination_details': dict(self.destination_networks)
        }
    
    def generate_block_internet_acl(self):
        """Generate ACL rules to block most of the internet"""
        # Define common private/allowed networks
        allowed_networks = [
            "10.0.0.0/8",      # Private Class A
            "172.16.0.0/12",   # Private Class B
            "192.168.0.0/16",  # Private Class C
            "127.0.0.0/8",     # Loopback
        ]
        
        # Block everything else (0.0.0.0/0) except allowed
        block_rules = []
        
        # Rule 1: Allow internal networks
        for network in allowed_networks:
            block_rules.append({
                "rule_num": len(block_rules) + 1,
                "source": "any",
                "destination": network,
                "service": "any",
                "action": "accept",
                "track": "log"
            })
        
        # Rule 2: Block everything else
        block_rules.append({
            "rule_num": len(block_rules) + 1,
            "source": "any",
            "destination": "0.0.0.0/0",
            "service": "any",
            "action": "drop",
            "track": "log"
        })
        
        return block_rules
    
    def print_summary(self):
        """Print analysis summary"""
        print("\n" + "="*60)
        print("CHECK POINT ACL ANALYSIS SUMMARY")
        print("="*60)
        
        print(f"\nSource Networks (summarized to /24): {len(self.summarized_sources)}")
        for network in self.summarized_sources[:10]:  # Show first 10
            original_ips = self.source_networks[network]
            print(f"  {network} <- covers {len(original_ips)} original IPs")
        
        if len(self.summarized_sources) > 10:
            print(f"  ... and {len(self.summarized_sources) - 10} more")
        
        print(f"\nDestination Networks (summarized to /24): {len(self.summarized_destinations)}")
        for network in self.summarized_destinations[:10]:  # Show first 10
            original_ips = self.destination_networks[network]
            print(f"  {network} <- covers {len(original_ips)} original IPs")
        
        if len(self.summarized_destinations) > 10:
            print(f"  ... and {len(self.summarized_destinations) - 10} more")


def create_example_checkpoint_rules():
    """Create example Check Point rules"""
    return [
        {
            "name": "Allow Web Access",
            "source": ["192.168.1.10", "192.168.1.20", "192.168.1.30"],
            "destination": ["8.8.8.8", "8.8.4.4", "1.1.1.1"],
            "service": "http,https",
            "action": "accept"
        },
        {
            "name": "Block Suspicious IPs",
            "source": ["10.0.0.0/8"],
            "destination": ["185.220.101.1", "185.220.101.50", "192.0.2.100"],
            "service": "any",
            "action": "drop"
        },
        {
            "name": "Database Access",
            "source": ["172.16.10.5", "172.16.10.10", "172.16.10.15"],
            "destination": ["172.16.20.100", "172.16.20.101"],
            "service": "mysql",
            "action": "accept"
        }
    ]


if __name__ == "__main__":
    # Initialize analyzer
    analyzer = CheckPointACLAnalyzer()
    
    # Create example rules
    example_rules = create_example_checkpoint_rules()
    
    print("Original Check Point Rules:")
    print(json.dumps(example_rules, indent=2))
    
    # Analyze rules
    summary = analyzer.analyze_rules(example_rules)
    
    # Print summary
    analyzer.print_summary()
    
    # Generate block-most-internet rules
    print("\n" + "="*60)
    print("EXAMPLE: ACL TO BLOCK MOST OF THE INTERNET")
    print("="*60)
    
    block_rules = analyzer.generate_block_internet_acl()
    print("\nGenerated Block Rules:")
    print(json.dumps(block_rules, indent=2))
    
    # Save results
    with open('/home/claude/checkpoint_analysis.json', 'w') as f:
        json.dump({
            'original_rules': example_rules,
            'summary': summary,
            'block_internet_rules': block_rules
        }, f, indent=2)
    
    print("\n✓ Analysis saved to checkpoint_analysis.json")
