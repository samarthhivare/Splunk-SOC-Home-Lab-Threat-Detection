# Splunk-SOC-Home-Lab-Threat-Detection
End-to-End SOC Home Lab simulating real-world cyber attacks (Kali Linux) and detecting threats on Windows Server 2019 using Splunk SIEM, Sysmon, and MITRE ATT&amp;CK framework.


# Enterprise SOC Home Lab: Attack Simulation & Threat Detection with Splunk

## Lab Architecture
- **SIEM Server:** Ubuntu Linux running Splunk Enterprise (`192.168.233.130`)
- **Target Endpoint:** Windows Server 2019 with Sysmon (`192.168.233.132`)
- **Attacker Machine:** Kali Linux (`192.168.233.150`)

---

## Practical 1: Inbound Port Scan Attack (MITRE ATT&CK: T1046)
- **Attack Executed:** `sudo nmap -sS -sV -p 1-500 192.168.233.132`
- **Detection Query:** `index=main "192.168.233.150" EventCode=5156`
- **Incident Summary:** Detected inbound reconnaissance across 500 ports from an external Kali IP and created a scheduled Splunk alert rule.

### Investigation Proofs
[Nmap Attack](1_Practical1_Nmap_Attack.png)
[Splunk Detection](2_Practical1_Splunk_Raw_Logs.png)
