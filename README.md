
# SOC Investigation Lab | Threat Detection & Incident Analysis with Splunk

## Project Overview

This project documents two security investigations conducted using **Splunk Enterprise** in a simulated Security Operations Center (SOC) environment.

The objective was to investigate security alerts, analyze log data, identify suspicious activities, collect supporting evidence, and assess potential security incidents from an L1 SOC Analyst perspective.

### Investigations

1. **SSH Brute Force Attack** – Investigation of repeated SSH authentication failures against a Linux server.
2. **WordPress Web Shell Activity** – Investigation of suspicious HTTP requests and potential web shell activity targeting a WordPress application.

The investigations follow a structured SOC workflow, from initial alert triage to evidence collection, event correlation, incident assessment, and security recommendations.

---

## Tools & Technologies

| Category | Tools / Technologies |
|---|---|
| SIEM | Splunk Enterprise |
| Query Language | SPL (Search Processing Language) |
| Operating Systems | Linux, Windows |
| Log Sources | Linux Authentication Logs, Apache Access Logs |
| Security Monitoring | SSH, HTTP, WordPress |
| Investigation Techniques | Event Correlation, IOC Analysis, Timeline Reconstruction |
| Documentation | GitHub, Markdown |

---

# Investigation 01 – SSH Brute Force Attack

**Incident Type:** Authentication Attack  
**Target Host:** `tryhackme-2404`  
**Source IP:** `10.10.242.248`  
**Target Account:** `john.smith`  
**Date:** 17 September 2025

## 1. Alert Identification

The investigation started with a Splunk alert named:

`Brute Force Activity Detection`

The alert identified repeated SSH authentication failures originating from a single source IP and targeting a Linux host.

The first step was to inspect the available events and identify the affected host, source IP, authentication service, and targeted accounts.

### Evidence – Initial Alert

![Linux Alert Overview](screenshots/01-linux-alert-overview.png)

## 2. Log Investigation

The following index and sourcetype were identified:

- **Index:** `linux-alert`
- **Sourcetype:** `linux_secure`
- **Source:** `auth.log`

### Step 1 – Initial Event Search

```spl
index="linux-alert"
| reverse
```

**Objective:** Review the available Linux security events and understand the event distribution.

### Step 2 – Filtering Failed Authentication Attempts

```spl
index="linux-alert" "10.10.242.248" "failed"
| reverse
```

**Objective:**
- Filter events associated with the suspicious source IP.
- Identify failed SSH authentication attempts.
- Examine targeted usernames.
- Observe authentication patterns and timestamps.

### Evidence – Failed SSH Logins

![SSH Failed Login Attempts](screenshots/02-ssh-failed-logins.png)

## 3. Investigation Findings

The analysis identified the following activity:

| Finding | Result |
|---|---|
| Target Host | `tryhackme-2404` |
| Source IP | `10.10.242.248` |
| Target Account | `john.smith` |
| Failed Login Attempts | 500 |
| Attack Duration | 5 minutes |
| Privilege Escalation Account | `root` |

Additional authentication attempts were observed against:

- `emma.johnson`
- `sarah.williams`
- `david.miller`

The logs showed repeated SSH authentication failures, including attempts against invalid usernames.

## 4. Security Assessment

The high volume of failed authentication attempts within a short period, combined with the use of multiple usernames, is consistent with automated brute-force activity.

The investigation also identified privilege escalation to the `root` account, indicating a potentially successful compromise.

**Assessment: True Positive – malicious activity identified.**

## 5. Recommended Mitigations

- Restrict SSH access to trusted IP addresses.
- Disable password-based SSH authentication where possible.
- Enforce strong authentication and MFA where supported.
- Implement account lockout and rate-limiting policies.
- Monitor repeated authentication failures.
- Investigate privileged account activity.
- Review account creation and persistence mechanisms.

---

# Investigation 02 – WordPress Web Shell Activity

**Incident Type:** Potential Web Shell Activity  
**Target Resource:** `web.trywinme.thm`  
**Suspicious IP:** `171.251.232.40`  
**Date:** 14 September 2025

## 1. Alert Identification

The second investigation started with an alert named:

`Potential Web Shell Upload Detected`

The alert involved suspicious activity against a WordPress application.

The objective was to investigate HTTP traffic, identify suspicious requests, examine requested resources, and determine whether the activity was consistent with web shell usage.

## 2. HTTP Log Analysis

The investigation focused on Apache access logs.

### Step 1 – Identify Attacker Traffic

```spl
* 171.251.232.40 *POST*
| reverse
```

**Objective:**
- Identify POST requests originating from the suspicious IP.
- Examine requested URLs and HTTP status codes.
- Identify interactions with WordPress endpoints.

### Evidence – Hydra Brute Force Activity

![Hydra Brute Force](screenshots/03-hydra-brute-force.png)

### Step 2 – Investigate WordPress Administrative Endpoints

```spl
* 171.251.232.40 *POST*
| reverse
| search uri_path="/wp-admin/admin-ajax.php"
```

**Objective:**
- Filter requests targeting the WordPress administrative endpoint.
- Identify suspicious interactions with the application.
- Examine HTTP referer information.
- Correlate requests using timestamps and source IP.

The investigation identified requests targeting:

`/wp-admin/admin-ajax.php`

The HTTP access logs also showed interactions with the WordPress Theme Editor.

### Evidence – Administrative Requests

![WordPress Administrative Requests](screenshots/04-linux-alert-investigation.png)

## 3. URI and Web Shell Investigation

Further investigation focused on URI paths and references to suspicious PHP files.

The logs revealed activity involving:

`b374k.php`

The file appeared in the WordPress Theme Editor URL:

`/wp-admin/theme-editor.php?file=b374k.php&theme=blocksy`

This finding was relevant because it linked the suspicious activity to a PHP file referenced within the WordPress Theme Editor.

### Evidence – URI Path Analysis

![Web Shell URI Analysis](screenshots/05-webshell-uri-analysis.png)

## 4. Investigation Findings

| Finding | Result |
|---|---|
| Target Application | WordPress |
| Suspicious IP | `171.251.232.40` |
| Initial Hydra Activity | `2025-09-14 21:20:27` |
| Suspicious File | `b374k.php` |
| HTTP Method | POST |
| Main Endpoint | `/wp-admin/admin-ajax.php` |
| Requests via Web Shell | 4 |
| Browser | Chrome 138 |
| Operating System | Windows 10 |

### Identified User-Agent

```text
Mozilla/5.0 (Windows NT 10.0; Win64; x64)
AppleWebKit/537.36 (KHTML, like Gecko)
Chrome/138.0.0.0 Safari/537.36
```

The investigation identified four requests associated with the web shell activity.

### Evidence – Web Shell Investigation

![Web Shell Investigation](screenshots/06-webshell-investigation.png)

## 5. Security Assessment

The combination of suspicious HTTP POST requests, activity involving the WordPress Theme Editor, and references to `b374k.php` is consistent with potential web shell activity.

The observed requests provide evidence of suspicious interaction with the application.

**Assessment: True Positive – suspicious web application activity identified.**

Note: The available access logs support the identification of suspicious activity and web shell interaction. Additional file integrity, application, and server-side logs would be required to independently confirm the exact upload event and establish the full extent of compromise.

## 6. Recommended Mitigations

- Restrict access to WordPress administrative interfaces.
- Review WordPress administrator accounts and permissions.
- Inspect theme files for unauthorized modifications.
- Remove confirmed malicious files.
- Update WordPress, themes, and plugins.
- Monitor suspicious POST requests and administrative endpoints.
- Implement file integrity monitoring.
- Review web server logs for additional indicators of compromise.

---

# Investigation Methodology

Both investigations followed a structured SOC workflow:

| Phase | Activity |
|---|---|
| 1. Alert Triage | Identify the alert and understand the reported activity. |
| 2. Data Collection | Identify relevant indexes, sourcetypes, and log sources. |
| 3. Log Analysis | Build SPL searches to filter suspicious events. |
| 4. Investigation | Examine IP addresses, usernames, endpoints, and timestamps. |
| 5. Evidence Collection | Capture relevant Splunk searches and event results. |
| 6. Timeline Analysis | Reconstruct the observed sequence of activities. |
| 7. Incident Assessment | Evaluate whether the activity is consistent with a security incident. |
| 8. Recommendations | Identify security controls and remediation actions. |

---

# Skills Demonstrated

Through these investigations, I practiced and demonstrated the following skills:

- SIEM monitoring and alert triage using Splunk Enterprise.
- Writing and refining SPL queries.
- Linux authentication log analysis.
- SSH brute-force detection.
- HTTP and Apache access log analysis.
- WordPress security investigation.
- Identification of suspicious IP addresses and usernames.
- Analysis of HTTP methods, URI paths, and User-Agent strings.
- Event correlation and timeline reconstruction.
- Evidence collection and incident documentation.
- Security assessment and mitigation recommendations.

---

# Project Conclusion

These investigations demonstrate a practical approach to security event analysis from an L1 SOC Analyst perspective.

The main focus was not only identifying suspicious events, but understanding the context behind them, selecting relevant log sources, developing targeted searches, correlating evidence, and documenting findings in a structured manner.

The ability to investigate an alert, explain the evidence, and communicate findings is a fundamental skill in Security Operations.

---

## Disclaimer

This project was conducted in a simulated educational cybersecurity lab environment.

All IP addresses, hostnames, usernames, and events are presented for educational and portfolio purposes. No unauthorized systems were accessed.

The findings are based on the log evidence available during the exercises and should not be interpreted as a complete forensic investigation.
