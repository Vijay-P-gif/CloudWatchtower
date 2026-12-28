# Optional Wazuh lab — prepared, unverified
No installed Wazuh service or version was identified on this Windows host. Template v1 is a project revision. Compare the installed manager and agent versions against their matching documentation before enabling anything. The [current CloudTrail integration guide](https://documentation.wazuh.com/current/cloud-security/amazon/services/supported-services/cloudtrail.html) describes the aws-s3 module. Review the [quickstart sizing](https://documentation.wazuh.com/current/quickstart.html) before using a separate Linux installation.

For 1–25 agents the quickstart lists 4 vCPUs, 8 GB RAM and 50 GB storage. Only about 3.2 GiB host RAM was free at audit, so avoid running a local indexer stack alongside Docker Desktop. Budget Linux VM, engine and volume overhead separately. Prefer an isolated installation with private network access. No stack was deployed.

```mermaid
flowchart LR
  Trail --> S3[Private S3]
  S3 --> Module[AWS module]
  Module --> Manager --> Indexer --> Dashboard
  Dashboard -. manual evidence ID review .-> Case[Local incident]
```

1. Resolve the S3 eligibility issue manually only after cost review. Check a temporary profile or supported instance role against the installed Wazuh AWS module. Temporary login cache support has not been established. Do not mount the host credential directory or use long-term keys.
2. Review infrastructure/terraform/main.tf reader permissions. Validate exact listing prefixes. The reader has no deletion permission. Keep log deletion disabled.
3. Review infrastructure/wazuh/cloudtrail-v1.xml. Replace placeholders in a private copy. Merge only the bucket section if a module already exists. It is disabled by default.
4. Test rules-v1.xml with the synthetic JSON in sample-logs/synthetic using wazuh-logtest on a separate authorized lab. Verify decoded field names and local rule ID availability. Review outcome before escalating.
5. Use the dashboard port check for localhost 55000. It does not verify API credentials or indexing. Check manager logs for bucket analysis, region, prefix, permission, clock skew or queue issues. Keep the dashboard private. The adapter accepts a simplified local JSON fixture. An authenticated indexer bridge is outstanding.
