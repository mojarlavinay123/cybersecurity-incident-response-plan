# Cybersecurity Incident Response – Supporting Project

**Prepared by:** M. Vinay Kumar Reddy  
**Internship task:** Week 2 – Incident Response Plan Creation  
**Submission date:** 28 November 2026

## Project overview
This small defensive learning project demonstrates a basic way to review authentication logs during incident triage. It reads a local sample log file, counts failed sign-in events by source IP address, and reports addresses that exceed a configurable threshold.

It is a learning aid for the incident response plan, not a production security monitoring system.

## Files
- `incident_log_analyzer.py` – Python script for reviewing the supplied sample log.
- `sample_auth.log` – fictional sample events created for this project.
- `README.md` – project documentation.

## Requirements
- Python 3.8 or newer
- No third-party packages required

## Run
From this folder, run:

```bash
python incident_log_analyzer.py sample_auth.log
```

To change the alert threshold:

```bash
python incident_log_analyzer.py sample_auth.log --threshold 3
```

## What it does
1. Reads each line in the sample log.
2. Counts events marked `FAILED_LOGIN` by source IP.
3. Prints a triage summary for IPs with failed-login counts at or above the threshold.
4. Reports malformed or unrecognized lines without stopping the whole run.

## Example interpretation
A high number of failed sign-in events can be a signal worth investigating, but it does not prove malicious activity. Analysts should correlate with identity-provider logs, successful sign-ins, MFA events, user reports, known maintenance, and other context before declaring an incident.

## Limitations
- Uses a simple fictional log format, not a universal system log format.
- Does not block IP addresses, access accounts, connect to networks, or change systems.
- A threshold alert is only an investigation lead; false positives are possible.
- Do not upload real company logs, personal information, credentials, tokens, or confidential data to a public repository.

## Suggested repository description
A beginner-friendly defensive log triage demo supporting a cybersecurity incident response plan.
