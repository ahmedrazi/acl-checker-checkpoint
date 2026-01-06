#!/usr/bin/env python3
"""
Main Check Point ACL Processing Script
Integrates parsing, analysis, and network summarization
"""

import ipaddress
from collections import defaultdict
import json

# Import our modules
import sys
sys.path.insert(0, '/Users/rahmed/Documents/checkpoint_analyzer')

from checkpoint_parser import CheckPointRuleParser, create_sample_checkpoint_rulefile
from checkpoint_acl_analyzer import CheckPointACLAnalyzer


class NetworkSummarizer:
    """Summarize IP addresses and networks to /24 blocks"""
    
    @staticmethod
    def summarize_to_cidr(ip_list: list, target_prefix: int = 24) -> dict:
        """
        Summarize list of IPs/networks to target CIDR prefix
        
        Args:
            ip_list: List of IP addresses or networks
            target_prefix: Target prefix length (24 for /24, 32 for /32)
        
        Returns:
            Dictionary mapping summarized networks to original IPs
        """
        network_map = defaultdict(set)
        
        for ip_str in ip_list:
            try:
                # Try to parse as network first
                try:
                    network = ipaddress.ip_network(ip_str, strict=False)
                    ip_addr = network.network_address
                except ValueError:
                    # Try as IP address
                    ip_addr = ipaddress.ip_address(ip_str)
                
                # Create target network (e.g., /24)
                if target_prefix == 32:
                    # Individual host
                    target_net = ipaddress.ip_network(f"{ip_addr}/32")
                else:
                    # Summarize to /24 or other prefix
                    target_net = ipaddress.ip_network(
                        f"{ip_addr}/{target_prefix}", 
                        strict=False
                    )
                
                network_map[str(target_net)].add(ip_str)
                
            except (ValueError, ipaddress.AddressValueError) as e:
                print(f"Warning: Could not parse {ip_str}: {e}")
                continue
        
        return dict(network_map)
    
    @staticmethod
    def optimize_networks(networks: list) -> list:
        """Optimize a list of networks by merging adjacent ones"""
        if not networks:
            return []
        
        # Convert to ip_network objects
        net_objects = []
        for net_str in networks:
            try:
                net_objects.append(ipaddress.ip_network(net_str))
            except ValueError:
                continue
        
        # Sort networks
        net_objects.sort()
        
        # Try to collapse/summarize
        try:
            collapsed = list(ipaddress.collapse_addresses(net_objects))
            return [str(net) for net in collapsed]
        except Exception:
            return [str(net) for net in net_objects]


def generate_block_internet_rules():
    """
    Generate optimized ACL rules to block most of the internet
    while allowing private/internal networks
    """
    
    # RFC 1918 Private networks
    private_nets = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ]
    
    # Special use networks to allow
    special_nets = [
        "127.0.0.0/8",      # Loopback
        "169.254.0.0/16",   # Link-local
    ]
    
    # Common public services you might want to allow
    allowed_public = [
        "8.8.8.0/24",       # Google DNS
        "1.1.1.0/24",       # Cloudflare DNS
    ]
    
    rules = []
    rule_num = 1
    
    # Allow private networks
    print("\n" + "="*70)
    print("OPTIMIZED ACL TO BLOCK MOST OF THE INTERNET")
    print("="*70)
    
    for network in private_nets:
        rule = {
            "rule": rule_num,
            "name": f"Allow Private Network {network}",
            "source": "any",
            "destination": network,
            "service": "any",
            "action": "accept",
            "track": "none",
            "comment": f"RFC 1918 - Private network"
        }
        rules.append(rule)
        rule_num += 1
    
    # Allow special networks
    for network in special_nets:
        rule = {
            "rule": rule_num,
            "name": f"Allow Special {network}",
            "source": "any",
            "destination": network,
            "service": "any",
            "action": "accept",
            "track": "none",
            "comment": "Special use addresses"
        }
        rules.append(rule)
        rule_num += 1
    
    # Optional: Allow specific public services
    for network in allowed_public:
        rule = {
            "rule": rule_num,
            "name": f"Allow DNS Service {network}",
            "source": "any",
            "destination": network,
            "service": "domain-udp,domain-tcp",
            "action": "accept",
            "track": "log",
            "comment": "Public DNS services"
        }
        rules.append(rule)
        rule_num += 1
    
    # BLOCK EVERYTHING ELSE
    rule = {
        "rule": rule_num,
        "name": "Block All Internet Traffic",
        "source": "any",
        "destination": "0.0.0.0/0",
        "service": "any",
        "action": "drop",
        "track": "alert",
        "comment": "Default deny - blocks most of the internet"
    }
    rules.append(rule)
    
    return rules


def main():
    """Main processing function"""
    
    print("="*70)
    print("CHECK POINT ACL PROCESSOR - IP SUMMARIZATION TO /24")
    print("="*70)
    
    # Step 1: Create and parse sample rule file
    print("\n[1] Creating sample Check Point rule file...")
    sample_content = create_sample_checkpoint_rulefile()
    
    with open('/Users/rahmed/Documents/checkpoint_analyzer/checkpoint_rules.fws', 'w') as f:
        f.write(sample_content)
    
    print("    ✓ Rule file created: checkpoint_rules.fws")
    
    # Step 2: Parse the rules
    print("\n[2] Parsing Check Point rules...")
    parser = CheckPointRuleParser()
    rules = parser.parse_rulesbase_fws(sample_content)
    print(f"    ✓ Parsed {len(rules)} rules")
    
    # Step 3: Extract all IPs
    print("\n[3] Extracting IP addresses...")
    all_sources = []
    all_destinations = []
    
    for rule in rules:
        all_sources.extend(rule['source'])
        all_destinations.extend(rule['destination'])
    
    print(f"    ✓ Found {len(all_sources)} source addresses")
    print(f"    ✓ Found {len(all_destinations)} destination addresses")
    
    # Step 4: Summarize to /24
    print("\n[4] Summarizing to /24 networks...")
    summarizer = NetworkSummarizer()
    
    source_summary = summarizer.summarize_to_cidr(all_sources, 24)
    dest_summary = summarizer.summarize_to_cidr(all_destinations, 24)
    
    print(f"    ✓ Summarized sources to {len(source_summary)} /24 networks")
    print(f"    ✓ Summarized destinations to {len(dest_summary)} /24 networks")
    
    # Step 5: Display results
    print("\n" + "="*70)
    print("SOURCE NETWORKS (/24 SUMMARY)")
    print("="*70)
    for network, original_ips in sorted(source_summary.items())[:15]:
        print(f"  {network:20s} <- {', '.join(sorted(original_ips))}")
    
    print("\n" + "="*70)
    print("DESTINATION NETWORKS (/24 SUMMARY)")
    print("="*70)
    for network, original_ips in sorted(dest_summary.items())[:15]:
        print(f"  {network:20s} <- {', '.join(sorted(original_ips))}")
    
    # Step 6: Generate block-internet rules
    print("\n[5] Generating optimized block rules...")
    block_rules = generate_block_internet_rules()
    
    for rule in block_rules:
        print(f"\n  Rule {rule['rule']}: {rule['name']}")
        print(f"    Source: {rule['source']}")
        print(f"    Dest: {rule['destination']}")
        print(f"    Action: {rule['action'].upper()}")
        print(f"    Comment: {rule['comment']}")
    
    # Step 7: Save all results
    print("\n[6] Saving results...")
    
    # Convert sets to lists for JSON serialization
    source_summary_json = {k: list(v) for k, v in source_summary.items()}
    dest_summary_json = {k: list(v) for k, v in dest_summary.items()}
    
    results = {
        'original_rules': rules,
        'source_summary_24': source_summary_json,
        'destination_summary_24': dest_summary_json,
        'block_internet_rules': block_rules,
        'statistics': {
            'total_rules': len(rules),
            'unique_source_24_networks': len(source_summary),
            'unique_dest_24_networks': len(dest_summary),
            'total_block_rules': len(block_rules)
        }
    }
    
    output_file = '/Users/rahmed/Documents/checkpoint_analyzer/checkpoint_analysis_results.json'
    with open(output_file, 'w') as f:
        json.dump(results, f, indent=2)
    
    print(f"    ✓ Results saved to: {output_file}")
    
    # Summary
    print("\n" + "="*70)
    print("PROCESSING COMPLETE")
    print("="*70)
    print(f"  Original rules processed: {len(rules)}")
    print(f"  Source networks (/24): {len(source_summary)}")
    print(f"  Destination networks (/24): {len(dest_summary)}")
    print(f"  Block rules generated: {len(block_rules)}")
    print("="*70)


if __name__ == "__main__":
    main()
