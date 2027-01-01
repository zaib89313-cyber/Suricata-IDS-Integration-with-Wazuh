Suricata IDS Integration with Wazuh
Cyberster Blue Team Internship, Batch 2, Week 3
Author: Akhtar Zaib
Overview
A network detection lab: Suricata 8.0.9 runs on Kali Linux in IDS (alert-only) mode, and the 
Wazuh agent forwards eve.json alerts to the Wazuh dashboard.
Lab
Role
Detail
Sensor and test machine
Target
SIEM
Kali Linux, 192.168.56.102, 
interface eth1
Windows host, 192.168.56.1
Wazuh server and dashboard
Data flow: test traffic → Suricata → eve.json → Wazuh agent → Wazuh dashboard
Detections
SID
Detection
Test
Result
1001001
1001002
1001003
Custom rules
Nmap-like SYN 
scan
Path traversal 
URI
nmap -sS
curl --path
as-is
ICMP echo burst ping -c 30 -i 
0.1
Confirmed
Confirmed
Confirmed
alert tcp any any -> $HOME_NET any (msg:"CYBERSTER LAB Nmap-like SYN scan"; 
flags:S; ack:0; flow:stateless; detection_filter: track by_src, count 20, 
seconds 5, unique_on dst_port; sid:1001001; rev:1;)
alert http any any -> $HOME_NET any (msg:"CYBERSTER LAB possible path 
traversal URI"; flow:established,to_server; http.uri.raw; content:"../"; 
sid:1001002; rev:1;)
alert icmp any any -> $HOME_NET any (msg:"CYBERSTER LAB ICMP echo burst"; 
itype:8; detection_filter: track by_src, count 20, seconds 5; sid:1001003; 
rev:1;)
How to reproduce
1.
2.
3.
Install: sudo apt install suricata jq, then sudo suricata-update.
Set HOME_NET and add local.rules under rule-files in suricata.yaml.
Validate: sudo suricata -T -c /etc/suricata/suricata.yaml -v, then restart 
Suricata.
4.
Add /var/log/suricata/eve.json (format json) as a localfile in the Wazuh 
5.
agent configuration and restart the agent.
Run the tests only against your own lab machines.
Lessons learned
• Keep each rule on one line, and check that it loads: a running service does not prove 
it.
• Detection thresholds decide whether a test raises an alert.
• Synchronise clocks before correlating events.
Files
• Akhtar_Zaib_Week3_Report.pdf: full report with screenshots
