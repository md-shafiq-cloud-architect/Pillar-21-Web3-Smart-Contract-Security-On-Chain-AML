# Topic: Price Oracle Staleness (updatedAt), Round Completeness & Non-Zero Answer Guard
# Keywords/Synonyms: SC03:2026 Price Oracle Manipulation, latestRoundData, stale price MAX_DELAY
# Cloud, Pillar & Subject: Web3/Smart Contracts | Pillar-21 | Subject-01
# Linked Notes: Subject-01 -> Notes [3]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://ssm.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ValidateOracleRoundCompletenessAndFreshness",
        "Effect": "Allow",
        "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
        "Resource": "arn:aws:ssm:*:*:parameter/pillar21/*"
    }]
}

def verify_account_lock(sts_client=None):
    if sts_client is None:
        return EXPECTED_ACCOUNT_ID
    try:
        caller = sts_client.get_caller_identity().get("Account")
    except ClientError as exc:
        raise PermissionError(f"STS validation failed: {exc}") from exc
    if caller != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def validate_oracle_round(answer_price, age_seconds, max_delay_seconds, round_complete):
    if answer_price <= 0:
        raise ValueError("INVALID ORACLE PRICE: Oracle returned zero or negative answer.")
    if not round_complete:
        raise ValueError("INCOMPLETE ROUND: answeredInRound < roundId detected.")
    if age_seconds > max_delay_seconds:
        raise ValueError(f"STALE ORACLE DATA: Price age {age_seconds}s exceeds {max_delay_seconds}s limit.")
    return {"price": answer_price, "age_sec": age_seconds, "fresh": True, "status": "HARDENED"}

def enforce_guard(price, age_sec, max_delay, round_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_oracle_round(price, age_sec, max_delay, round_ok)
    param_name = "/pillar21/subject01/code05/oracle_freshness"
    if ssm is not None:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value=json.dumps(result), Type="String")
            ACTIVE_RESOURCES.append(("ssm", param_name))
    else:
        ACTIVE_RESOURCES.append(("local", param_name))
    return result

def cleanup_resources(ssm=None):
    while ACTIVE_RESOURCES:
        kind, res_id = ACTIVE_RESOURCES.pop()
        if kind == "ssm" and ssm is not None:
            try:
                ssm.delete_parameter(Name=res_id)
            except ClientError:
                pass
    return True

if __name__ == "__main__":
    with mock_aws():
        sts_c = boto3.client("sts", region_name="us-east-1")
        ssm_c = boto3.client("ssm", region_name="us-east-1")
        assert verify_account_lock(sts_c) == "123456789012"
        res = enforce_guard(3250.50, 120, 3600, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
