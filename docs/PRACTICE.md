# Interview and demonstration practice
## 30 project questions
1. What analyst problem does CloudWatchtower solve?
2. How does the parser support both export formats?
3. Why use Boto3 on the host?
4. How is the profile kept out of React?
5. What identifies a duplicate?
6. Why include account and region?
7. What happens at the page cap?
8. How does the overlap help?
9. Which late arrivals can still be missed?
10. Why normalize to UTC?
11. How is IST computed?
12. Why keep MFA nullable?
13. What is a recorded failure?
14. How do you avoid declaring a failed IAM change successful?
15. What supports rule 31?
16. How do you tune thresholds?
17. What causes false positives in burst detection?
18. Why store a rule snapshot?
19. What does a transaction protect?
20. Why use Alembic?
21. How are demo and live rows separated?
22. What is shared across modes?
23. How does Argon2 protect local passwords?
24. How do session digests work?
25. Why require a custom header?
26. Where is authorization enforced?
27. How do you limit spreadsheet formula risks?
28. What did the browser test verify?
29. What did the AWS check fail to establish?
30. What would you redesign for a million events?
## 20 AWS questions
1. How do temporary credentials differ from access keys?
2. What does STS identify?
3. How does a role differ from a user?
4. What does a trust policy control?
5. What does a permissions policy control?
6. How does explicit deny affect evaluation?
7. What does a regional lookup return?
8. Why check us-east-1 for global IAM activity?
9. How do trails differ from event history?
10. Which events describe object access?
11. What does readOnly tell an analyst?
12. What is the purpose of MFA context?
13. How does Block Public Access affect a bucket policy?
14. Why restrict delivery with SourceArn?
15. What does SSE-S3 protect?
16. What do CloudTrail digest files help validate?
17. What is an additional management event copy?
18. Why can S3 fail when STS succeeds?
19. How can pagination affect completeness?
20. What should you check before activating a service?
## 20 SOC questions
1. How do events differ from findings?
2. When do you open an incident?
3. How do severity and confidence differ?
4. What makes a useful evidence reference?
5. How do you identify an approved change?
6. Why preserve source time?
7. What makes an alert a false positive?
8. How does benign activity differ from a false positive?
9. How do you prioritize a logging gap?
10. How do you triage repeated denials?
11. What could explain a burst of reads?
12. When should you contact a resource owner?
13. What does missing telemetry imply?
14. Who authorizes containment?
15. How do you document uncertainty?
16. Which data should stay out of notifications?
17. How do you hand over an open case?
18. Why track remediation separately?
19. How do you validate recovery?
20. How would you improve a noisy rule?
## Ten investigation exercises
For each exercise record the IDs, UTC time, hypothesis, competing explanation and next authorized check.

1. Search for CreateEnvironment. Explain the eligibility decision without escalating it as an attack.
2. Follow the new-user correlation. Verify that both events name lab-new.
3. Find StopLogging. Identify the next sensitive configuration event and explain the possible monitoring gap.
4. Review the public ingress signal. Determine which raw request fields the lab generator uses for TCP 22.
5. Compare the three-denial rule with the four-failure rule. Identify overlapping evidence.
6. Compare successful and failed console responses. Explain what missing MFA means.
7. Filter the IAM page. Check whether its count changes when the date range narrows.
8. Open an incident from a high finding. Assign an owner and add a change-review note.
9. Record a hypothetical owner-approved remediation and close the case. Update the finding independently.
10. Export the case and compare evidence IDs with the drawer. Confirm the note body was withheld.

## Two-minute explanation
**0–30 seconds** — I built CloudWatchtower to practice cloud monitoring and SOC investigations. My starting point was a practical question. When an AWS action fails or changes access, how can an analyst identify the caller, find supporting records and decide whether to escalate? The default lab runs locally with fictional identities and documentation IP addresses.

**30–60 seconds** — I use Boto3 to query regional CloudTrail management history with the existing temporary login. The parser handles embedded JSON and normalizes timestamps. It retains the original event ID but reduces exposure of account and identity information. I distinguish a recorded failure from a request with no recorded API error.

**60–90 seconds** — Python rules review individual events and short sequences. For example, a new IAM user followed by an administrator policy attachment deserves review. The application keeps both evidence references. An analyst can inspect the outcome, assign a case, write notes and generate a report. A CloudShell subscription error follows an operational review path.

**90–120 seconds** — I verified the application using automated tests, a real Edge session and local PostgreSQL. A bounded AWS check also confirmed read access to CloudTrail. S3 returned an eligibility error, so I kept that integration separate. My next improvements would be more efficient database queries and better replay for delayed events.

## Five-minute demonstration
- 0–1 min — Sign in to a fresh demo, point out the mode, time range and actual event count. Compare an hour with a week.
- 1–2 min — Filter failed events. Open CreateEnvironment. Explain error classification, UTC, IST and the limited evidence.
- 2–3 min — Open the IAM correlation, show both event IDs and discuss approvals. Open Detection Rules and run the demo test.
- 3–4 min — Create and assign a case. Add a note with an owner verification step. Show the audit entry.
- 4–5 min — Download the PDF, compare evidence and explain redaction. Close with the test report and account limitations.

## Resume examples
- Built a local AWS CloudTrail investigation dashboard with Python, FastAPI, React and PostgreSQL. Implemented 33 review rules and a 251-event synthetic training lab.
- Verified a read-only regional AWS lookup and tested finding-to-incident workflows, access controls and PDF exports using pytest and Playwright.
