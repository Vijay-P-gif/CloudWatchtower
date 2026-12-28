"""Optional local interfaces. No external delivery is enabled on startup."""

import json, gzip, os, socket, ssl, smtplib
from email.message import EmailMessage
from events import parse, levels
from collector import client, boto3, regions


def wazuh_health():
    try:
        with socket.create_connection(("127.0.0.1", 55000), timeout=1):
            return "Local port reachable, authentication unverified"
    except OSError:
        return "Disconnected"


def wazuh_event(alert):
    return parse(alert.get("data", alert)["aws"])


def s3_events(api, bucket, key):
    if not key.startswith("AWSLogs/") or not key.endswith(".json.gz"):
        raise ValueError("Unexpected object")
    body = api.get_object(Bucket=bucket, Key=key)["Body"]
    try:
        with gzip.GzipFile(fileobj=body) as stream:
            payload = stream.read(16_000_001)
            if len(payload) > 16_000_000:
                raise ValueError("Oversize")
            return [parse(e) for e in json.loads(payload)["Records"]]
    finally:
        body.close()


def send(channel, severity):
    if (
        channel not in ("sns", "smtp")
        or os.getenv("ENABLE_DELIVERY") != channel
        or severity not in levels
    ):
        raise ValueError("Delivery disabled")
    message = f"CloudWatchtower / {severity} / Open the local inbox to review evidence."
    if channel == "sns":
        api = client(boto3.Session(profile_name="cloudwatchtower"), "sns", regions[0])
        api.publish(TopicArn=os.environ["SNS_TOPIC"], Message=message)
    else:
        email = EmailMessage()
        email["From"] = os.environ["MAIL_FROM"]
        email["To"] = os.environ["MAIL_TO"]
        email["Subject"] = "CloudWatchtower review"
        email.set_content(message)
        with smtplib.SMTP_SSL(
            os.environ["SMTP_HOST"], timeout=8, context=ssl.create_default_context()
        ) as relay:
            relay.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
            relay.send_message(email)
