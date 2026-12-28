# Investigation playbook
1. Select scope, region and time. Check collection health and whether the window was capped.
2. Preserve the evidence IDs and UTC timestamps. Compare IST before correlating with local change records.
3. Inspect identity type, pseudonym, role, source and outcome. Establish whether a request was denied or merely lacks an API error.
4. Link the finding to an incident, assign a local owner and record an initial hypothesis. Keep notes free of secrets.
5. Review neighboring role, trust, logging and access changes. Seek independent current-state evidence from the resource owner.
6. Escalate confirmed unauthorized activity. Coordinate containment with the owner. This application does not change AWS resources.
7. Record remediation, verification and remaining uncertainty. Close the incident and update the finding separately. Export a report. Analyst note bodies are withheld.

For the simulated CloudShell CreateEnvironment error, classify it as an operational service error requiring account eligibility review. Check entitlement before considering escalation. A subscription error alone is insufficient evidence of compromise.
