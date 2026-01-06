# Check Point ACL Analyzer & Network Summarizer

A Python toolkit for analyzing Check Point firewall rules and summarizing IP addresses into /24 CIDR blocks.

## Features

✅ **Parse Check Point rule files** - Read and process Check Point firewall rules  
✅ **IP Summarization** - Automatically summarize IPs to /24 networks  
✅ **Network Analysis** - Identify source and destination patterns  
✅ **Block Internet Rules** - Generate optimized ACL to block most of the internet  
✅ **Dictionary-based tracking** - Use Python dictionaries to map networks efficiently  

## Files

```
checkpoint_acl_analyzer.py   - Core analysis and summarization engine
checkpoint_parser.py         - Parse Check Point rule files
process_checkpoint_acl.py    - Main processing script (integrate everything)
checkpoint_rules.fws         - Sample Check Point rule file
checkpoint_analysis_results.json - Output results
```

## Quick Start

### 1. Process Check Point Rules

```bash
python3 process_checkpoint_acl.py
```

This will:
- Parse Check Point rules
- Extract all IP addresses
- Summarize to /24 networks
- Generate block rules
- Save results to JSON

### 2. Custom Rule File

```python
from checkpoint_parser import CheckPointRuleParser

parser = CheckPointRuleParser()
rules = parser.load_from_file('your_rules.fws')
```

### 3. Summarize IPs to /24

```python
from checkpoint_acl_analyzer import NetworkSummarizer

summarizer = NetworkSummarizer()

ips = ['192.168.1.10', '192.168.1.20', '192.168.2.5']
summary = summarizer.summarize_to_cidr(ips, target_prefix=24)

# Result: {'192.168.1.0/24': ['192.168.1.10', '192.168.1.20'],
#          '192.168.2.0/24': ['192.168.2.5']}
```

## Example: Block Most of Internet

Here's an optimized ACL that allows only private networks:

```
Rule 1: Allow Private Network 10.0.0.0/8
  Action: ACCEPT
  
Rule 2: Allow Private Network 172.16.0.0/12
  Action: ACCEPT
  
Rule 3: Allow Private Network 192.168.0.0/16
  Action: ACCEPT
  
Rule 4: Allow Special 127.0.0.0/8
  Action: ACCEPT
  
Rule 5: Allow Special 169.254.0.0/16
  Action: ACCEPT
  
Rule 6: Allow DNS Service 8.8.8.0/24
  Action: ACCEPT
  
Rule 7: Allow DNS Service 1.1.1.0/24
  Action: ACCEPT
  
Rule 8: Block All Internet Traffic 0.0.0.0/0
  Action: DROP  ← Blocks everything else!
```

## Check Point Rule File Format

The parser supports this simple format:

```
# num|name|source|destination|service|action|track
1|Allow Web|192.168.1.0/24|0.0.0.0/0|http,https|accept|log
2|Block Tor|any|185.220.101.0/24|any|drop|alert
3|Allow SSH|10.0.0.5|192.168.50.0/24|ssh|accept|log
```

## Dictionary-Based IP Tracking

The tool uses Python dictionaries for efficient IP address tracking:

```python
# Network dictionary maps /24 networks to original IPs
network_dict = {
    '192.168.1.0/24': ['192.168.1.10', '192.168.1.20', '192.168.1.30'],
    '10.0.0.0/24': ['10.0.0.5', '10.0.0.8'],
    '8.8.8.0/24': ['8.8.8.8', '8.8.4.4']
}
```

## Python ipaddress Library Usage

We use Python's built-in `ipaddress` library:

```python
import ipaddress

# Create IP network
network = ipaddress.ip_network('192.168.1.0/24')

# Convert IP to /24 network
ip = ipaddress.ip_address('192.168.1.50')
network_24 = ipaddress.ip_network(f"{ip}/24", strict=False)
# Result: 192.168.1.0/24

# Collapse adjacent networks
nets = [
    ipaddress.ip_network('192.168.1.0/24'),
    ipaddress.ip_network('192.168.2.0/24')
]
collapsed = list(ipaddress.collapse_addresses(nets))
# Result: [IPv4Network('192.168.0.0/23')]  ← Merged!
```

## Understanding /24 Networks

A /24 network (also called a Class C network) contains 256 IP addresses:

- **192.168.1.0/24** = 192.168.1.0 → 192.168.1.255
- **10.0.5.0/24** = 10.0.5.0 → 10.0.5.255

### Why Summarize to /24?

1. **Reduces rule count** - 100 IPs → 1 or 2 /24 networks
2. **Easier management** - Work with networks instead of individual IPs
3. **Better performance** - Fewer rules = faster processing
4. **Cleaner policies** - More readable and maintainable

## Example Output

```
SOURCE NETWORKS (/24 SUMMARY)
======================================================================
  192.168.1.0/24       <- 192.168.1.10, 192.168.1.20, 192.168.1.30
  10.0.0.0/24          <- 10.0.0.5, 10.0.0.8
  8.8.8.0/24           <- 8.8.8.8

DESTINATION NETWORKS (/24 SUMMARY)  
======================================================================
  172.16.20.0/24       <- 172.16.20.100, 172.16.20.101
  8.8.8.0/24           <- 8.8.8.8
  8.8.4.0/24           <- 8.8.4.4
```

## Advanced Usage

### Loop Through Rules and Extract IPs

```python
from checkpoint_parser import CheckPointRuleParser

parser = CheckPointRuleParser()
rules = parser.load_from_file('checkpoint_rules.fws')

# Loop through all rules
for rule in rules:
    print(f"Rule: {rule['name']}")
    
    # Extract sources
    for src in rule['source']:
        print(f"  Source: {src}")
    
    # Extract destinations  
    for dst in rule['destination']:
        print(f"  Destination: {dst}")
```

### Custom CIDR Summarization

```python
# Summarize to /16 instead of /24
summary_16 = summarizer.summarize_to_cidr(ips, target_prefix=16)

# Summarize to /32 (individual hosts)
summary_32 = summarizer.summarize_to_cidr(ips, target_prefix=32)
```

## Use Cases

1. **Firewall Audit** - Analyze existing rules and identify patterns
2. **Rule Optimization** - Reduce number of firewall rules
3. **Network Segmentation** - Identify /24 blocks for network design
4. **Security Hardening** - Block most of internet while allowing internal
5. **Compliance** - Document and analyze firewall policies

## Requirements

```bash
pip install ipaddress --break-system-packages
# Note: ipaddress is built into Python 3.3+
```

## Tips

- Start with `/24` for most use cases
- Use `/16` for very large networks
- Use `/32` when you need individual IP tracking
- Always allow RFC 1918 private networks before blocking internet
- Test block rules in staging before production!

## Common Check Point Locations

```
# Check Point rule files typically located at:
$FWDIR/conf/rulebases_5_0.fws
$FWDIR/conf/objects_5_0.C
$CPDIR/conf/local.arp

# On Linux: /opt/CPsuite-*/fw1/conf/
# On Windows: C:\Program Files\CheckPoint\
```

## Troubleshooting

**Problem:** IP addresses not parsing correctly  
**Solution:** Check if IPs are in CIDR notation (e.g., 192.168.1.0/24)

**Problem:** Too many /24 networks  
**Solution:** Try summarizing to /16 or use optimize_networks()

**Problem:** Private IPs blocked  
**Solution:** Ensure allow rules come BEFORE the deny-all rule

## License

Free to use for network security and administration purposes.

---

**Author:** Network Security Tools  
**Version:** 1.0  
**Last Updated:** December 2024
