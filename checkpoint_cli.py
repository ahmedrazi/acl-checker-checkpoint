#!/usr/bin/env python3
"""
Command-line interface for Check Point ACL analysis
Usage: python3 checkpoint_cli.py [command] [options]
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, '/home/claude')
from checkpoint_parser import CheckPointRuleParser
from process_checkpoint_acl import NetworkSummarizer, generate_block_internet_rules


def summarize_command(args):
    """Summarize IPs from a file or stdin"""
    if args.file:
        with open(args.file, 'r') as f:
            ips = [line.strip() for line in f if line.strip()]
    else:
        print("Enter IP addresses (one per line, Ctrl+D when done):")
        ips = [line.strip() for line in sys.stdin if line.strip()]
    
    summarizer = NetworkSummarizer()
    summary = summarizer.summarize_to_cidr(ips, target_prefix=args.prefix)
    
    print(f"\n{'='*60}")
    print(f"IP SUMMARIZATION (/{args.prefix})")
    print(f"{'='*60}")
    print(f"Original IPs: {len(ips)}")
    print(f"Summarized networks: {len(summary)}")
    print(f"\nResults:")
    print(f"{'='*60}")
    
    for network, original_ips in sorted(summary.items()):
        print(f"{network:20s} <- {', '.join(sorted(original_ips)[:5])}")
        if len(original_ips) > 5:
            print(f"{' '*20}    (and {len(original_ips)-5} more)")
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(summary, f, indent=2, default=list)
        print(f"\n✓ Saved to {args.output}")


def parse_command(args):
    """Parse Check Point rule file"""
    parser = CheckPointRuleParser()
    
    try:
        rules = parser.load_from_file(args.file)
        
        print(f"\n{'='*60}")
        print(f"PARSED CHECK POINT RULES")
        print(f"{'='*60}")
        print(f"File: {args.file}")
        print(f"Total rules: {len(rules)}")
        
        if args.verbose:
            print(f"\nRules:")
            for i, rule in enumerate(rules, 1):
                print(f"\n  Rule {i}: {rule.get('name', 'Unnamed')}")
                print(f"    Source: {', '.join(rule['source'][:3])}")
                print(f"    Destination: {', '.join(rule['destination'][:3])}")
                print(f"    Action: {rule['action']}")
        
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(rules, f, indent=2)
            print(f"\n✓ Saved to {args.output}")
        
    except Exception as e:
        print(f"Error parsing file: {e}")
        sys.exit(1)


def block_command(args):
    """Generate block-internet rules"""
    rules = generate_block_internet_rules()
    
    print(f"\n{'='*60}")
    print("BLOCK INTERNET ACL RULES")
    print(f"{'='*60}")
    print(f"Total rules: {len(rules)}\n")
    
    for rule in rules:
        print(f"Rule {rule['rule']}: {rule['name']}")
        print(f"  Source: {rule['source']}")
        print(f"  Destination: {rule['destination']}")
        print(f"  Action: {rule['action'].upper()}")
        if args.verbose:
            print(f"  Comment: {rule['comment']}")
        print()
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(rules, f, indent=2)
        print(f"✓ Saved to {args.output}")


def analyze_command(args):
    """Full analysis of Check Point rules"""
    parser = CheckPointRuleParser()
    rules = parser.load_from_file(args.file)
    
    # Extract IPs
    all_sources = []
    all_destinations = []
    for rule in rules:
        all_sources.extend(rule['source'])
        all_destinations.extend(rule['destination'])
    
    # Summarize
    summarizer = NetworkSummarizer()
    src_summary = summarizer.summarize_to_cidr(all_sources, args.prefix)
    dst_summary = summarizer.summarize_to_cidr(all_destinations, args.prefix)
    
    print(f"\n{'='*60}")
    print("FULL ACL ANALYSIS")
    print(f"{'='*60}")
    print(f"File: {args.file}")
    print(f"Rules: {len(rules)}")
    print(f"Source /{args.prefix} networks: {len(src_summary)}")
    print(f"Destination /{args.prefix} networks: {len(dst_summary)}")
    
    print(f"\n{'='*60}")
    print(f"TOP SOURCE NETWORKS (/{args.prefix})")
    print(f"{'='*60}")
    for net in sorted(src_summary.keys())[:10]:
        ips = src_summary[net]
        print(f"{net:20s} <- {len(ips)} IPs")
    
    print(f"\n{'='*60}")
    print(f"TOP DESTINATION NETWORKS (/{args.prefix})")
    print(f"{'='*60}")
    for net in sorted(dst_summary.keys())[:10]:
        ips = dst_summary[net]
        print(f"{net:20s} <- {len(ips)} IPs")
    
    if args.output:
        results = {
            'rules': rules,
            'source_summary': {k: list(v) for k, v in src_summary.items()},
            'destination_summary': {k: list(v) for k, v in dst_summary.items()}
        }
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n✓ Full analysis saved to {args.output}")


def main():
    parser = argparse.ArgumentParser(
        description='Check Point ACL Analysis Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Summarize IPs from file
  %(prog)s summarize -f ips.txt -p 24

  # Parse Check Point rules
  %(prog)s parse -f checkpoint_rules.fws

  # Generate block-internet rules
  %(prog)s block -o block_rules.json

  # Full analysis
  %(prog)s analyze -f checkpoint_rules.fws -p 24 -o analysis.json
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Command to execute')
    
    # Summarize command
    summarize_parser = subparsers.add_parser('summarize', help='Summarize IP addresses')
    summarize_parser.add_argument('-f', '--file', help='Input file with IPs (one per line)')
    summarize_parser.add_argument('-p', '--prefix', type=int, default=24, 
                                  help='CIDR prefix length (default: 24)')
    summarize_parser.add_argument('-o', '--output', help='Output JSON file')
    summarize_parser.set_defaults(func=summarize_command)
    
    # Parse command
    parse_parser = subparsers.add_parser('parse', help='Parse Check Point rule file')
    parse_parser.add_argument('-f', '--file', required=True, help='Check Point rule file')
    parse_parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parse_parser.add_argument('-o', '--output', help='Output JSON file')
    parse_parser.set_defaults(func=parse_command)
    
    # Block command
    block_parser = subparsers.add_parser('block', help='Generate block-internet rules')
    block_parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    block_parser.add_argument('-o', '--output', help='Output JSON file')
    block_parser.set_defaults(func=block_command)
    
    # Analyze command
    analyze_parser = subparsers.add_parser('analyze', help='Full ACL analysis')
    analyze_parser.add_argument('-f', '--file', required=True, help='Check Point rule file')
    analyze_parser.add_argument('-p', '--prefix', type=int, default=24,
                               help='CIDR prefix length (default: 24)')
    analyze_parser.add_argument('-o', '--output', help='Output JSON file')
    analyze_parser.set_defaults(func=analyze_command)
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        sys.exit(1)
    
    args.func(args)


if __name__ == '__main__':
    main()
