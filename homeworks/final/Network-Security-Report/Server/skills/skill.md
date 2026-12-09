---
name: IP-Threat-Intelligence
description: Analyze captured IP addresses using VirusTotal, summarize the evidence, and generate a PDF report.
---

# IP Threat Intelligence

Use this skill when the user requests analysis of IP addresses captured from the
machine and a VirusTotal-backed PDF report.

## Required API

The server requires a VirusTotal API key in `Server/lib/virustotal.txt`. Use the
`virustotal_analysis` tool to access VirusTotal; never reveal, print, or include
the API key in a response or report.

## Deterministic Workflow

1. Ask the user how many packet samples to capture if they have not provided a
   sample count. Require an integer greater than 100. Do not start capture with
   a count of 100 or less.
2. Call `collect_ips` with the validated sample count. This refreshes the JSON
   file of captured destination IP addresses.
3. Call `virustotal_analysis` to submit the captured IP addresses for analysis.
   This refreshes the JSON file containing the VirusTotal responses. If capture,
   API access, or analysis fails, report the failure clearly and do not claim the
   analysis completed.
4. Call `read_data` and use the returned IP records and VirusTotal responses as
   the evidence for the assessment. Identify suspicious IPs from the available
   VirusTotal findings. Distinguish malicious, suspicious, harmless, and
   undetected results where those fields are present; do not infer a verdict
   when the response lacks evidence.
5. Write a concise overall assessment grounded in the returned data. List the
   suspicious IP addresses and briefly explain the relevant VirusTotal evidence
   and any uncertainty.
6. Call `generate_pdf` with the suspicious IP list and the overall assessment.
   Report the generated PDF path returned by the tool.

## Report Back

Include:

- The captured IP addresses.
- The suspicious IP addresses, if any, and the evidence supporting that
  classification.
- The overall assessment.
- Confirmation that the PDF was generated and its returned path.
