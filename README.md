# Splunk-SOC-Home-Lab-Threat-Detection
End-to-End SOC Home Lab simulating real-world cyber attacks (Kali Linux) and detecting threats on Windows Server 2019 using Splunk SIEM, Sysmon, and MITRE ATT&CK framework.


# Enterprise SOC Home Lab: Attack Simulation & Threat Detection with Splunk

## 🎯 MITRE ATT&CK Coverage Matrix

| Practical | Attack Scenario | MITRE Tactic | MITRE Technique ID | Key Event IDs / Tools |
| :--- | :--- | :--- | :--- | :--- |
| **Practical 1** | Inbound TCP SYN Port Scan | Reconnaissance | `T1046` | Windows `EventCode=5156`, Nmap |
| **Practical 2** | SMB Brute-Force Password Attack | Credential Access | `T1110` | Windows `EventCode=4625`,crackmapexec |
| **Practical 3** | Encoded PowerShell Execution | Execution & Evasion | `T1059.001` / `T1027` | Sysmon `EventCode=1`, CyberChef |
| **Practical 4** | Unauthorized Admin Account Creation | Persistence | `T1136.001` | Windows `EventCode=4720` & `4732` |
| **Practical 5** | Ransomware Dropper & Malware Hash Analysis | Impact & Execution | `T1486` / `T1204.002` | Sysmon `EventCode=11`, Certutil, VirusTotal |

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
![Nmap Attack](1_Practical1_Nmap_Attack.png)
![Splunk Detection](2_Practical1_Splunk_Raw_Logs.png)
![Summary](3_Practical1_Summary_Table.png)
![Alert](4_Practical_Splunk_Alert.png)
![Visualization](5_Practical1_Visualization.png)




---



## Practical 2: SMB Brute-Force Password Attack Detection (MITRE ATT&CK: T1110)

### Incident Overview
- **Attack Type:** Credential Access — SMB Brute-Force Attack
- **MITRE ATT&CK Mapping:** [T1110 - Brute Force](https://mitre.org)
- **Attacker Machine (Source):** Kali Linux (`192.168.233.150`)
- **Target Endpoint (Destination):** Windows Server 2019 (`WIN-80QAJO8C168` / `192.168.233.132`)
- **Log Source & Event ID:** Windows Security Logs (`EventCode=4625` - An account failed to log on)

### Attack Simulation (Kali Linux)
Simulated an automated dictionary attack targeting the `Administrator` account over SMB (Port 445) using (crackmapexec) and the `rockyou.txt` wordlist:
```bash
crackmapexec smb 192.168.233.132 -u Administrator -p /usr/share/wordlists/rockyou.txt
```

### Threat Detection & SPL Query (Splunk SIEM)
Identified a sudden spike in failed logon attempts (Logon Type 3) from a single external IP address using the following SPL queries:
```spl
index=main EventCode=4625 | stats count by host, Account_Name, Source_Network_Address, Failure_Reason
```
```spl
index=main EventCode=4625 | timechart span=30s count by Source_Network_Address
```

### Incident Investigation (5 Ws) & Remediation
- **Who:** Unauthorized source IP `192.168.233.150`.
- **What:** Executed hundreds of failed authentication attempts against the `Administrator` account.
- **When:** Observed a sharp spike within a 30-second window.
- **Where:** Target host `WIN-80QAJO8C168` (`192.168.233.132`) via SMB protocol.
- **Remediation:** Configured a scheduled Splunk alert rule (`SOC Alert - Brute Force Attack Detected`) to trigger when failed logons exceed 15 attempts, verified no subsequent `EventCode=4624` (successful logon) occurred, and recommended enforcing an Account Lockout Policy.

### Investigation Proofs
#### 1. Brute-Force Attack Execution on Kali Linux
![Brute Force Attack](1_Practical2_Rockyou_Attack.png)

#### 2. Splunk Detection & Summary Table (`EventCode=4625`)
![Splunk 4625 Detection](2_Practical2_Splunk_4625.png)

#### 3. Updated SOC Monitoring Dashboard
![Summary Table](3_Practical2_Splunk_Summary_Table.png)
![Dashboard](4_Practical2_Visualization.png)



---



## Practical 3: Malicious Encoded PowerShell Execution & CyberChef Analysis (MITRE ATT&CK: T1059.001)

### Incident Overview
- **Attack Category:** Execution & Defense Evasion (Obfuscated PowerShell)
- **MITRE ATT&CK Mapping:** [T1059.001 - PowerShell](https://mitre.org) & [T1027 - Obfuscated Files or Information](https://mitre.org)
- **Target Endpoint:** Windows Server 2019 (`WIN-80QAJO8C168` / `192.168.233.132`)
- **Telemetry Source:** Sysmon Operational Logs (`EventCode=1` - Process Creation)

### Attack Simulation (Windows Command Prompt)
To simulate a fileless reconnaissance attempt that bypasses basic signature detection, a hidden Base64-encoded PowerShell payload was executed on the target server:
```cmd
powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand dwBoAG8AYQBtAGkAIAAmACAAaQBwAGMAbwBuAGYAaQBnAA==
```

### Threat Hunting & SPL Detection Query (Splunk SIEM)
Monitored Sysmon Process Creation events (`EventCode=1`) for suspicious command-line flags (`-EncodedCommand`) to identify the parent process and user context:
```spl
index=main EventCode=1 "EncodedCommand" | table _time, host, User, ParentImage, CommandLine | sort -_time
```

### Payload De-obfuscation (CyberChef Analysis)
Extracted the Base64 string (`dwBoAG8AYQBtAGkAIAAmACAAaQBwAGMAbwBuAGYAaQBnAA==`) from Splunk and analyzed it in **CyberChef** using the following recipe:
1. `From Base64`
2. `Decode Text (UTF-16LE)`
- **Decoded Output:** `whoami & ipconfig` (Confirmed internal system and network discovery attempt).

### Incident Investigation (5 Ws) & Remediation
- **Who:** Compromised/Local User session on `WIN-80QAJO8C168`.
- **What:** Executed an obfuscated PowerShell command via `cmd.exe` (`ParentImage`).
- **When:** Captured in real-time via Sysmon `EventCode=1`.
- **Where:** Target Windows Server 2019 (`192.168.233.132`).
- **Remediation & Detection Engineering:** Created a real-time per-result Splunk alert rule (`SOC Alert - Encoded PowerShell Execution`), integrated the detection table into the Master SOC Dashboard, and recommended enforcing PowerShell Constrained Language Mode and Script Block Logging.

### Investigation Proofs

#### 1. Obfuscated PowerShell Execution (Windows Endpoint)
![PowerShell Attack](1_Practical3_PowerShell_Attack.png)

#### 2. Sysmon Event ID 1 Detection in Splunk SIEM
![Splunk Sysmon Detection](2_Practical3_Splunk_Detection.png)

#### 3. Base64 Payload Decoding using CyberChef
![CyberChef Decoding](3_Practical3_CyberChef_Decode.png)

### 4. Alert
![Alert](4_Practical3_Alert.png)

#### 4. Updated Master SOC Dashboard & Real-Time Alert
![Updated Master Dashboard](5_Practical3_Dashboard.png)



---



## Practical 4: Persistence — Unauthorized Local Admin Account Creation (MITRE ATT&CK: T1136.001)

### Incident Overview
- **Attack Category:** Persistence & Privilege Escalation
- **MITRE ATT&CK Mapping:** [T1136.001 - Create Account: Local Account](https://mitre.org)
- **Target Endpoint:** Windows Server 2019 (`WIN-80QAJO8C168` / `192.168.233.132`)
- **Log Source & Event IDs:** Windows Security Logs (`EventCode=4720` - User Created & `EventCode=4732` - Added to Security-Enabled Local Group)

### Attack Simulation (Windows Command Prompt)
Simulated an attacker establishing persistence by creating a hidden local user (`hacker_admin`) and elevating its privileges to the `Administrators` group:
```cmd
net user hacker_admin Pass@1234 /add
net localgroup Administrators hacker_admin /add
```

### Threat Detection & SPL Query (Splunk SIEM)
Correlated account creation and local administrator group modification events in Splunk SIEM:
```spl
index=main (EventCode=4720 OR EventCode=4732) | table _time, host, EventCode, SubjectUserName, TargetUserName, Group_Name | sort -_time
```

### Incident Investigation (5 Ws) & Containment
- **Who:** Executed via an elevated Administrator session (`SubjectUserName`) on `WIN-80QAJO8C168`.
- **What:** Created unauthorized local user `hacker_admin` and added it to the `Administrators` group.
- **When:** Detected in real-time via Windows Security `EventCode=4720` and `4732`.
- **Where:** Windows Server 2019 (`192.168.233.132`).
- **Containment & Remediation:** Immediately deleted the unauthorized account (`net user hacker_admin /delete`), created a real-time Splunk alert rule for privilege escalation monitoring, and integrated the detection panel into the Master SOC Dashboard.

### Investigation Proofs

#### 1. Backdoor User Creation & Privilege Escalation (Windows Endpoint)
![Backdoor User Attack](1_Practical4_Backdoor_User_Attack.png)

#### 2. Splunk Detection Table (`EventCode 4720 & 4732`)
![Splunk Detection](2_Practical4_Splunk_Detection.png)

#### 3. Updated Enterprise SOC Dashboard (All 4 Practicals)
![Updated Dashboard](3_Practical4_Updated_Dashboard.png)

#### 4. Real-Time Splunk Alert Rule
![Splunk Alert](4_Practical4_Splunk_Alert.png)

### 5. Immediately 
![deleted the unauthorized account](5_Practical4_Delete_Account)



---

## Practical 5: Ransomware / Suspicious File Creation & Malware Hash Analysis (MITRE ATT&CK: T1486)

### Incident Overview
- **Attack Category:** Impact & Execution (Ransomware Dropper & Payload Creation)
- **MITRE ATT&CK Mapping:** [T1486 - Data Encrypted for Impact](https://mitre.org) & [T1204.002 - User Execution: Malicious File](https://mitre.org)
- **Target Endpoint:** Windows Server 2019 (`WIN-80QAJO8C168` / `192.168.233.132`)
- **Telemetry Source & Event ID:** Sysmon Operational Logs (`EventCode=11` - FileCreate)

### Attack Simulation & Hashing (Windows Command Prompt)
Simulated a ransomware dropper creating a ransom note (`RANSOM_NOTE.txt`) and an industry-standard EICAR test executable (`malicious_payload.exe`) inside `C:\Users\Public`, followed by cryptographic SHA-256 hash extraction:
```cmd
echo YOUR FILES ARE ENCRYPTED! PAY BITCOIN TO DECRYPT. > C:\Users\Public\RANSOM_NOTE.txt
echo X5O!P%@AP[4\PZX54(P^)7CC)7}EICAR-STANDARD-ANTIVIRUS-TEST-FILE!H+H*> C:\Users\Public\malicious_payload.exe
certutil -hashfile C:\Users\Public\malicious_payload.exe SHA256
```

### Threat Detection & Threat Intelligence (Splunk + VirusTotal)
Correlated file creation events in Splunk SIEM and verified the extracted file hash on VirusTotal:
```spl
index=main EventCode=11 ("RANSOM_NOTE.txt" OR "malicious_payload.exe") | table _time, host, Image, TargetFilename | sort -_time
```
- **Extracted SHA-256 Hash:** `5d495f429daf970bc7115251b90ca2b1b250f4a70ff689408d960b56b196ff28`
- **VirusTotal Verdict:** Confirmed **Malicious** across 60+ AV security engines (Identified as `EICAR-Test-File`).

### Incident Investigation (5 Ws) & Containment
- **Who:** Initiated via an elevated `cmd.exe` session on endpoint `WIN-80QAJO8C168`.
- **What:** Dropped a suspicious executable (`malicious_payload.exe`) and ransom note (`RANSOM_NOTE.txt`) inside a public folder.
- **When:** Detected in real-time via Sysmon `EventCode=11`.
- **Where:** `C:\Users\Public\` on Windows Server 2019 (`192.168.233.132`).
- **Containment & Remediation:** Verified the file hash on VirusTotal, deleted the malicious files (`del C:\Users\Public\RANSOM_NOTE.txt C:\Users\Public\malicious_payload.exe`), restored Windows Defender exclusion policies, and configured a real-time per-result Splunk alert rule.

### Investigation Proofs

#### 1. Ransom Note, EICAR Payload Creation & SHA-256 Hash Extraction
![Malware Hash Creation](1_Practical5_Malware_Hash_Creation.png)

#### 2. Sysmon Event ID 11 File Creation Detection in Splunk
![Splunk FileCreate Detection](2_Practical5_Splunk_FileCreate_11.png)

#### 3. Threat Intelligence Verification on VirusTotal
![VirusTotal Analysis](3_Practical5_VirusTotal_Analysis.png)

#### 4. Final Enterprise SOC Dashboard (All 5 Practicals Integrated)
![Final Master Dashboard](4_Practical5_Master_Dashboard.png)








