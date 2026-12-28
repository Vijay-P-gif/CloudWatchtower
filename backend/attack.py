"""Curated Enterprise ATT&CK mappings for observed cloud behaviors."""

RELEASE = "Enterprise ATT&CK v20.2"
SOURCE = "https://attack.mitre.org/resources/updates/"


def technique(identifier, name, rationale):
    return dict(
        id=identifier,
        name=name,
        rationale=rationale,
        version=RELEASE,
        source="https://attack.mitre.org/techniques/"
        + identifier.replace(".", "/")
        + "/",
    )


CREATE = technique(
    "T1136.003",
    "Create Account: Cloud Account",
    "IAM CreateUser establishes an identity that can receive cloud access.",
)
GRANT = technique(
    "T1098.003",
    "Account Manipulation: Additional Cloud Roles",
    "An administrator policy assignment grants additional cloud permissions.",
)
KEY = technique(
    "T1098.001",
    "Account Manipulation: Additional Cloud Credentials",
    "An IAM access key is an additional credential for a cloud identity.",
)
LOG = technique(
    "T1685.002",
    "Disable or Modify Tools: Disable or Modify Cloud Log",
    "Stopping or deleting a trail can reduce collection of cloud audit evidence.",
)
FIREWALL = technique(
    "T1686.001",
    "Disable or Modify System Firewall: Cloud Firewall",
    "Opening security group ingress can bypass an existing network access boundary.",
)
LOGIN = technique(
    "T1110",
    "Brute Force",
    "Repeated authentication failures can be a brute-force signal and require validation.",
)

DETECTIONS = {
    "1": [CREATE],
    "3": [GRANT],
    "7": [KEY],
    "13": [LOG],
    "14": [LOG],
    "23": [FIREWALL],
    "31": [CREATE, GRANT],
    "34": [LOGIN],
}
CORRELATIONS = {
    "login-recovery": [LOGIN],
    "identity-grant": [CREATE, GRANT],
    "key-activity": [KEY],
    "logging-privilege": [LOG],
}


def mappings(group, code):
    return (DETECTIONS if group == "detections" else CORRELATIONS).get(str(code), [])
