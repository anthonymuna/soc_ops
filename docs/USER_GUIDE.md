# NGAO SOC User Guide

**Version:** 1.0  
**Audience:** SOC analysts, investigators, commanders, managers, and system administrators  
**Last reviewed:** 30 July 2026

---

## Contents

1. [About NGAO SOC](#1-about-ngao-soc)
2. [How NGAO SOC works](#2-how-ngao-soc-works)
3. [Getting started](#3-getting-started)
4. [Accounts and sign-in](#4-accounts-and-sign-in)
5. [Navigation](#5-navigation)
6. [Analyst dashboard](#6-analyst-dashboard)
7. [Incidents and investigations](#7-incidents-and-investigations)
8. [Critical threats](#8-critical-threats)
9. [Predictive analysis](#9-predictive-analysis)
10. [Threat intelligence](#10-threat-intelligence)
11. [Threat hunting](#11-threat-hunting)
12. [Asset registry](#12-asset-registry)
13. [Reports and management](#13-reports-and-management)
14. [Threat map and executive dashboard](#14-threat-map-and-executive-dashboard)
15. [NGAO Brain](#15-ngao-brain)
16. [Settings](#16-settings)
17. [Mobile and tablet use](#17-mobile-and-tablet-use)
18. [Common workflows](#18-common-workflows)
19. [Troubleshooting and support](#19-troubleshooting-and-support)
20. [Security guidance](#20-security-guidance)
21. [Glossary](#21-glossary)

---

## 1. About NGAO SOC

NGAO SOC is a centralized security operations platform for monitoring, detecting, investigating, and reporting cyber threats. It combines security events from connected products with machine-learning detection, threat intelligence, MITRE ATT&CK mapping, guided investigation, threat hunting, and leadership reporting.

It helps teams answer:

- **What is happening?** Live events and anomalies show the current security picture.
- **How serious is it?** Severity, confidence, assets, and intelligence provide context.
- **What does it mean?** MITRE mappings and explanations describe likely attacker behaviour.
- **What should we do?** Investigation, triage, recommendations, hunting, and evidence records support response.
- **How are we improving?** Trends, reports, branch comparison, and health indicators show operational progress.

NGAO SOC is a decision-support system. Validate automated findings against source evidence and approved procedures before taking disruptive action.

![NGAO SOC logo](../frontend/public/logo.jpeg)

### Users and responsibilities

| User group | Typical responsibilities |
|---|---|
| SOC personnel | Monitor, investigate, enrich, triage, and hunt |
| Senior leadership | Review posture, risk trends, branches, and reports |
| System administrators | Manage accounts and protected platform configuration |
| Report consumers | Review and download generated or scheduled reports |

### Main capabilities

- Live pipeline statistics and anomaly timelines
- Machine-learning alerts and severity classification
- MITRE ATT&CK correlation
- Incident investigation and feedback
- Critical-threat shift reporting
- Predictive risk analysis
- IP intelligence enrichment
- Structured and AI-assisted hunting
- Asset discovery and search
- Executive and scheduled reporting
- Multi-site and connector filtering
- AI assistance through NGAO Brain
- Two-factor authentication and email password recovery

---

## 2. How NGAO SOC works

Security data enters through configured connectors. Events are normalized, indexed, analysed, and shown to authorized users.

![NGAO SOC system architecture](../project_architecture_minimal_1780560514411.png)

1. Wazuh and configured sources collect telemetry.
2. Ingestion services transport and normalize events.
3. Elasticsearch stores searchable events and alerts.
4. Detection services identify patterns and statistical anomalies.
5. Django provides authentication, application data, assets, hunts, and reporting APIs.
6. The React application provides analyst and executive workflows.
7. The responder handles approved actions where configured.

| Concept | Meaning |
|---|---|
| Event | Source record from an endpoint, device, service, or connector |
| Alert | Activity identified as suspicious by a rule, model, or integration |
| Incident | An alert recorded for investigation |
| Finding | Evidence and verdict recorded during a hunt |
| Asset | Known endpoint or system with site, criticality, and activity context |
| Indicator | Observable such as an IP address |
| Tactic/technique | MITRE ATT&CK classification of an adversary objective or method |

---

## 3. Getting started

You need a current Chrome, Edge, Firefox, or Safari browser; network access to the deployment; an approved account; and access to its email and authenticator.

The administrator supplies the deployment URL. A typical URL is:

```text
http://<server-address>:3000
```

Use HTTPS when available. Do not bypass certificate warnings unless directed by an administrator.

### First-time checklist

1. Verify your service number, rank, unit, email, and phone details.
2. Complete email verification.
3. Enrol Google Authenticator and protect the setup key.
4. Sign in and verify that you see the correct dashboard.
5. Select the correct site before site-specific investigation.
6. Review the unit's incident escalation and evidence-handling process.

---

## 4. Accounts and sign-in

### Login screen

![NGAO SOC desktop login screen](images/login-desktop.png)

- **SOC Personnel** uses the normal platform login and two-factor authentication.
- **System Admin** redirects approved administrators to the separate administration login.

To sign in:

1. Select **SOC Personnel**.
2. Enter your service number and password.
3. Select **Login**.
4. Enter the six-digit Google Authenticator code.
5. Select **Verify & Login**.

If a valid code is rejected, set the device time to automatic and try the next code.

### Register

Select **Register here**, then provide full name, service number, rank, service, unit, email, phone number where requested, password, and confirmation. Executive access can be selected only by eligible senior ranks; other accounts default to SOC Analyst access.

After registration, follow the email verification instructions. Scan the displayed QR code in Google Authenticator (or enter its setup key), enter the current code, and then sign in. Never share the QR code, setup key, password, or one-time code.

### Forgot password

1. Select **Forgot Password?**.
2. Enter the registered email address.
3. Select **Send Reset Code**.
4. Check Inbox, Spam, Junk, Promotions, and quarantine.
5. Enter the six-digit amber code in the branded NGAO SOC message. Its QR image represents the same reset code.
6. Submit the code, enter a new password, and confirm it.
7. Submit the password. It is updated in the database and the session is authenticated automatically.

Reset codes expire after **30 minutes** and cannot be reused after success. Use the newest message if you requested more than one. Resending is available after the displayed cooldown.

The reset screen requires 8–12 characters, uppercase and lowercase letters, a number, a supported special character, and matching entries.

### Log out

Use the desktop side-rail logout icon, executive-header logout, or **Logout** in the mobile bottom bar. Always log out from shared workstations.

---

## 5. Navigation

The analyst interface contains a header, desktop quick-access rail, main workspace, and floating NGAO Brain button.

| Item | Purpose |
|---|---|
| Dashboard | Pipeline, trends, MITRE activity, live feed, and triage |
| Incidents | Filter and investigate anomalies |
| Critical Threats | High-priority review and shift reporting |
| Predictive Analysis | Generated forecasts and risks |
| Threat Intel | Search and enrich IP indicators |
| Hunt | Queries, hypotheses, campaigns, and findings |
| Assets | Search and synchronize endpoint inventory |
| Reports | Generate, review, download, and delete reports |
| Management | Leadership summary, branches, risks, and archive |

Wide screens show tabs in the header. Smaller screens use the top-right menu. The desktop rail provides Dashboard, Map, Settings, and Logout.

**Connector** chooses the telemetry source; the current interface exposes Wazuh, while others appear when enabled. **Site** limits supported data to one configured location. Confirm both before escalation.

Eligible users can select the logo/dashboard switcher and move between **Executive Dashboard** and **Analyst Dashboard**.

---

## 6. Analyst dashboard

The dashboard refreshes automatically, currently at approximately ten-second intervals.

### Pipeline Stats

- **Logs Scanned:** source records evaluated.
- **ML Alerts:** alerts in the active view.
- **Critical:** alerts classified as critical.
- **Status:** event-store connectivity.
- **Timestamp:** most recent refresh.

An offline status or connection banner means values may be incomplete. Zero is not proof of no activity during an outage.

### Threat Landscape & Anomalies

The timeline shows alert and severity changes. Use spikes as investigation starting points and correlate them with operations and individual events.

### Live Incident Feed

Shows recent alerts and supports severity filtering. Use **Incidents** for full investigation.

### MITRE ATT&CK heatmap

Select a tactic or technique to populate **MITRE Filtered Events**. Clear the filter to restore the full view. Counts show mappings, not proof that a technique succeeded.

### Triage Queue

Review items requiring attention, refresh when needed, and process them according to local triage procedure.

---

## 7. Incidents and investigations

1. Open **Incidents**.
2. Filter by All, Critical, High, Medium, or Low.
3. Review event type, MITRE ID, explanation, source/destination IP, agent, and time.
4. Select **Investigate**.

Opening Incidents records previously unsaved alerts as threat feedback. **Saved** confirms storage.

The investigation window consolidates identity, severity, network context, endpoint/file/process data when available, model explanation, MITRE context, recommendations, and supporting fields.

Recommended sequence:

1. Verify time, site, connector, and affected agent.
2. Decide whether the network relationship is expected.
3. Compare the explanation with raw evidence.
4. Review MITRE and related alerts.
5. Enrich external IPs in Threat Intel.
6. Pivot to Hunt for surrounding activity.
7. Record evidence and escalate under local procedure.

| Severity | Typical handling |
|---|---|
| Critical | Immediate validation and escalation; assess containment |
| High | Prompt review and correlation |
| Medium | Normal-queue investigation; seek repetition/supporting signals |
| Low | Context review and tuning opportunity |

Severity is an aid. Mission context, asset criticality, confidence, and corroboration determine actual priority.

---

## 8. Critical threats

Select a critical threat, review its full details, choose Morning/Afternoon/Evening shift, and validate the generated **Incident / Event**, **Incident Description**, **Actions Taken**, and **Recommendations** sections before exporting or reporting them.

Do not report a recommended action as completed unless it was actually performed and recorded.

---

## 9. Predictive analysis

Open **Predictive Analysis**, select an available run, review its generation time and risk content, and use refresh/generate when a current analysis is required. Compare predictions with current incidents and operational changes.

Predictions indicate likelihood or deviation; they do not confirm compromise.

---

## 10. Threat intelligence

Summary cards show total tracked IPs, critical/high IPs, and pending enrichment.

1. Search by IP address or country.
2. Sort by **Threat Score**, **Last Seen**, or **Event Count**.
3. Select an IP.
4. Review location, ISP/network, score, first/last seen, targets, event history, and MITRE correlation.
5. Copy the IP for an approved tool or hunt, or refresh enrichment where available.

Reputation and geolocation may be stale or approximate. Proxies, cloud infrastructure, VPNs, and shared addresses can obscure origin. Internal addresses normally have little public context.

---

## 11. Threat hunting

### Quick hunt

Choose ML alerts or raw Wazuh logs, then filter by event type, source IP, destination IP, severity, and time range (one hour, 24 hours, seven days, 30 days, or all time). Run the query and pivot on useful fields. Save reusable searches with a clear name and description; saved queries can be rerun or deleted.

### AI-assisted hunt

Enter a focused request, for example:

```text
Find lateral movement from 10.100.120.18 over RDP or SSH in the last 7 days.
```

Review the generated logic and evidence; natural-language interpretation may not be exact.

### Hypotheses

Filter hypothesis playbooks by Initial Access, Discovery, Credential Access, Lateral Movement, Command and Control, Exfiltration, Privilege Escalation, or Impact. Open one to review its objective and approach.

### Campaigns

1. Select **Create Hunt Campaign**.
2. Name it and state its scope/objective.
3. Optionally link a hypothesis.
4. Enter scoped agents and IPs as comma-separated values.
5. Save, add reproducible notes, and update status: Active, Paused, Closed–Threat Confirmed, Closed–False Positive, or Escalated to Incident.

### Findings

Record a title, verdict (Confirmed Threat, Suspicious, False Positive, or Informational), target agent, source IP, event type, evidence description, and mitigation notes. Separate proven facts from assumptions and never put credentials or secrets in notes.

---

## 12. Asset registry

Search by hostname and filter by criticality or site. Review identity, addressing, platform/agent, site, criticality, and activity fields in the table.

Select **Sync Assets** once to request current inventory and wait for completion. If an endpoint remains absent, confirm its agent is enrolled and reporting. Authoritative ownership and criticality changes should follow asset-management procedure.

---

## 13. Reports and management

### Executive Security Reports

1. Choose Last 24 Hours, Last 7 Days, or Last 30 Days.
2. Generate the report and wait for completion.
3. Review timeline, severity chart, narrative, risks, and recommendations.
4. Download with the export control.
5. Reopen archived reports as needed; delete only when retention policy permits.

Before distribution, confirm period/site scope, validate counts and AI narrative, apply the correct classification, and use an approved channel.

### Management Dashboard

- **Top Risks:** highest-priority risk themes.
- **Branch Comparison:** posture across sites.
- **Scheduled Report Archive:** automatically generated reports.

Select **Download** beside an archived report. A missing branch can mean that no active site or data exists for the period.

---

## 14. Threat map and executive dashboard

### Threat Map

Select map markers or paths to inspect target and origin details. Geolocation is approximate and must not be treated as physical attribution.

### Executive Dashboard

Eligible users see Predictive Analysis, Baseline Deviations, Stalled Hunt Campaigns, Global Threat Actor Watch, Internal Threat Actor IPs, and service-health indicators. Use deviations to identify unusual changes and stalled campaigns to restore ownership. Corroborate threat-actor panels before action.

Use the dashboard switcher to return to the analyst view.

---

## 15. NGAO Brain

Select **AI Assistant Chat** to open NGAO Brain. Useful prompts include:

- `Summarize the highest-severity alerts in the last 24 hours.`
- `Explain MITRE technique T1110 and suggest validation steps.`
- `What should I verify before escalating this brute-force alert?`
- `Draft a hunt hypothesis for repeated SSH failures.`

Include a time, site, asset/indicator, and desired result. Do not paste passwords, tokens, private keys, authentication codes, or unauthorized data. Verify all AI claims against source evidence and procedure.

---

## 16. Settings

### Theme

Choose **Dark Mode** (default) or **Light Mode**. The preference applies to the current browser profile.

### Change password

Enter the current password, enter and confirm the new password, submit, and wait for the success message.

### External integrations

VirusTotal and Qwen AI are listed, but their visible **Configure** buttons are currently presentation placeholders. Production secrets are managed through protected deployment configuration, not these buttons.

### Platform details

The page displays the visible version, environment, backend framework, and frontend core. Include these details in a support request.

---

## 17. Mobile and tablet use

On phones, use the bottom bar for Home, Alerts, Map, Settings, and Logout, and the header menu for every other feature. Swipe within wide tables and rotate to landscape for dense charts or event fields.

On tablets/smaller laptops, use the header menu; connector and site selectors move into it when space is limited. A desktop screen is recommended for extended investigations and reports.

---

## 18. Common workflows

### Investigate a critical alert

1. Filter Incidents to Critical and confirm connector/site.
2. Investigate the affected asset and evidence.
3. Enrich external IPs.
4. Hunt surrounding activity.
5. Create/update a campaign and record findings.
6. Escalate and report only verified actions.

### Hunt an indicator

1. Copy it from an incident or intelligence profile.
2. Open Hunt and select the correct index/time range.
3. Search source and destination usage.
4. Pivot on agents, event types, and associated indicators.
5. Save the query/campaign and record evidence.

### Prepare a leadership update

1. Review Executive and Management dashboards.
2. Check top risks and stalled hunts.
3. Generate the correct reporting period.
4. Validate counts and narrative.
5. Download and distribute through an approved channel.

### Recover a password

1. Request a code from **Forgot Password?**.
2. Open the newest email.
3. Enter the code within 30 minutes.
4. set a compliant password and confirm successful login.

---

## 19. Troubleshooting and support

### Cannot sign in

- Confirm the correct access level and use the service number, not display name.
- Check Caps Lock and keyboard layout.
- Set authenticator-device time to automatic and try the next code.
- If unverified, complete email/account verification or contact an administrator.

### Password-reset email did not arrive

- Check Spam, Junk, Promotions, and quarantine.
- Confirm the registered address and wait a few minutes.
- Request only one new message after the cooldown and use the newest code.
- Add the approved sender to trusted contacts if policy permits.
- Ask an administrator to check the SMTP/gateway if delivery continues to fail.

### Code is invalid or expired

Enter all six digits, use the newest email, and finish within 30 minutes. Request a new code after cooldown if needed.

### Zero or stale dashboard data

Check for connection errors/offline status, connector, site, and last-refresh time. Wait for refresh and compare service health. Report the exact screen, site, connector, and timestamp.

### Missing asset

Clear filters, select **Sync Assets** once, and verify that the endpoint agent is enrolled and reporting.

### Incomplete intelligence

Refresh enrichment where available and confirm the external service is configured/reachable. Private IPs normally have limited public information.

### Report will not generate/download

Confirm the period has data, wait for generation, allow downloads from the NGAO SOC origin, and ask an administrator to verify report-service health.

### Layout does not fit

Reset zoom to 100%, use the feature menu, scroll inside tables, rotate a phone to landscape, and update the browser.

### What to send support

Never send passwords or tokens. Provide role/dashboard, exact date/time and timezone, feature/action, site/connector, exact error, browser/device, a redacted screenshot, and whether one or multiple users are affected.

Use the support route designated by the system administrator or SOC lead. Use the incident escalation channel for active security incidents.

---

## 20. Security guidance

- Use individual accounts and never share credentials.
- Never disclose passwords, reset/authenticator codes, setup keys, API keys, or private keys.
- Verify the application address before entering credentials.
- Log out from shared or unattended devices.
- Handle reports and screenshots according to classification.
- Validate AI, ML, geolocation, reputation, and MITRE results against evidence.
- Obtain authorization before blocking, isolation, deletion, or containment.
- Separate facts from assumptions in notes and reports.
- Report suspected account compromise immediately.

---

## 21. Glossary

| Term | Definition |
|---|---|
| 2FA | A second authentication factor used after the password |
| Anomaly | Activity differing from a learned or expected pattern |
| C2 | Command-and-control communication |
| Connector | Integration supplying security events |
| Enrichment | Added reputation, location, ownership, or history context |
| False positive | Alert determined not to be malicious |
| IOC | Indicator of compromise, such as a suspicious IP or hash |
| MITRE ATT&CK | Knowledge base of adversary tactics and techniques |
| ML | Machine learning |
| Pivot | Moving from evidence to related events, systems, or indicators |
| Severity | Critical, High, Medium, or Low priority classification |
| SIEM | Security information and event management |
| SOC | Security operations centre |
| Tactic | An adversary's high-level objective |
| Technique | A method used to achieve an adversary objective |
| Triage | Initial alert review and prioritization |
| TTP | Tactics, techniques, and procedures |

---

## Document maintenance

This guide describes the interface implemented as of 30 July 2026. Update it when navigation, permissions, workflows, integrations, password policy, or reporting behaviour changes. Recapture screenshots after material visual changes.
