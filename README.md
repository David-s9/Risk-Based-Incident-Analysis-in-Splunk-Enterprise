# Lab: Risk-Based Incident Analysis in Splunk Enterprise Security

## Objective
This lab demonstrates the end-to-end investigation of a **Risk-Based Alert (RBA)** within Splunk Enterprise Security. We will trace an asset that has exceeded its risk threshold, identify credential theft attempts (Mimikatz), and document the lateral movement and privilege escalation steps taken by the adversary.

---

## Task 1: Incident Initialization & Ownership
1. Navigate to the **Incident Review** dashboard.
2. Locate the risk-based finding: Capped Risk Threshold Exceeded - 24h - system=titan.
   - **Analysis:** This alert indicates that the asset **"titan"** has accumulated enough risk scores from multiple disparate events to trigger a high-priority investigation.
3. Click **Start Investigation** to initialize the container.

<img width="3838" height="1902" alt="pic7" src="https://github.com/user-attachments/assets/7bbd64c3-8c10-4ef2-b708-452ebc524cd2" />


4. In the investigation workbench, assign yourself as the **Owner** and update the **Status** to **In Progress**.
5. Review the **MITRE ATT&CK** matrix integration. This provides immediate context on the tactics and techniques (TTPs) associated with the risk scores, allowing for a structured hypothesis of the attack chain.

<img width="3829" height="1887" alt="pic8" src="https://github.com/user-attachments/assets/e16d7fae-3c3f-4332-b5b3-035a822e10c1" />


---

## Task 2: Notable Event Filtering & Triage
1. Return to the **Mission Control** or **Incident Review** dashboard to analyze the contributing events.
2. Given the high volume of search results, apply a filter to the **Urgency** column to display only **Critical** and **High** events.
3. Among the filtered results, a high-fidelity detection appears: **"Indicator of Mimikatz Activity."**
   - **Technical Note:** Mimikatz is a well-known post-exploitation tool used to extract plaintext passwords, hashes, and PINs from Windows memory.

<img width="3810" height="954" alt="pic9" src="https://github.com/user-attachments/assets/ebdec7ad-b5e7-4011-85ba-cd5546eb621b" />


---

## Task 3: Artifact Investigation & Account Changes
1. Add the relevant high-urgency findings to your active investigation.
2. Drill down into the first notable event: **"New Local Admin Account Detected."**
3. Open the **Investigate Asset Artifacts** menu for the source user Kpilsner and navigate to the **Changes** tab.
4. Under the **Account Management Changes** panel, we observe a suspicious sequence:
   - User Kpilsner created a new account: daffligem.
   - Security groups were modified to add daffligem to the **Administrators** group.
   - Access Control Lists (ACLs) were adjusted to persist these administrative privileges.

<img width="3792" height="1803" alt="pic10" src="https://github.com/user-attachments/assets/e81ba291-9288-493a-9778-b39ddaf9742a" />


---

## Task 4: Endpoint Analysis & PowerShell Deobfuscation
1. Pivot to the **Endpoint** tab to examine process execution logs for the asset **"titan."**
2. Identify a suspicious PowerShell execution occurring immediately after the privilege escalation.
3. The command string contains the `-ec` (**EncodedCommand**) flag followed by a Base64 string—a common technique for bypassing legacy string-based detections.

<img width="3823" height="1683" alt="pic11" src="https://github.com/user-attachments/assets/70a3418d-5568-4760-8c68-33fa26db3e9c" />


4. **Decoding & Analysis:** Using a tool like **CyberChef**, the Base64 string is decoded to reveal a connection to a remote IP.
5. The script invokes `passkey.ps1`, a known delivery method for loading Mimikatz directly into memory (**reflective loading**) to avoid disk-based antivirus detection.

---

## Investigation Summary & Remediation

### Incident Summary
A confirmed **True Positive** incident occurred. The kpilsner account was compromised and used to create a secondary administrative account (daffligem) for persistence. The attacker then executed encoded PowerShell scripts to communicate with an external Command & Control (C2) server and deployed Mimikatz for credential harvesting.

### Recommended Actions
- **Eradication:** Terminate all sessions associated with kpilsner and daffligem.
- **Recovery:** Delete the unauthorized daffligem account and reset credentials for the kpilsner account.
- **Forensics:** Perform a wider sweep of the network for the C2 IP to identify other compromised hosts.
- **Hardening:** Re-image the "titan" asset to ensure no persistent memory-resident threats remain.
