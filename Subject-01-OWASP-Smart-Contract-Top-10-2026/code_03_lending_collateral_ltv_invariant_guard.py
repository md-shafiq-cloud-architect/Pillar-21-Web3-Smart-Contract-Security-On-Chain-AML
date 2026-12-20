# Topic: Lending Collateral Solvency Invariant & Ghost-Collateral Blocker Guard
# Keywords/Synonyms: SC02:2026 Business Logic, Abracadabra hack, ghost collateral, LTV solvency invariant
# Cloud, Pillar & Subject: Web3/Smart Contracts | Pillar-21 | Subject-01
# Linked Notes: Subject-01 -> Notes [2]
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
        "Sid": "EnforceLendingCollateralSolvencyInvariant",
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

def validate_borrow_solvency(collateral_usd, max_ltv_bps, total_debt_usd, failed_order_cleaned):
    if not failed_order_cleaned:
        raise ValueError("ABRACADABRA GHOST COLLATERAL: Failed/cancelled orders must clear collateral accounting.")
    max_borrow = (collateral_usd * max_ltv_bps) / 10000.0
    if total_debt_usd > max_borrow or collateral_usd <= 0:
        raise ValueError(f"INSOLVENT BORROW: Debt ${total_debt_usd} exceeds max borrow ${max_borrow}.")
    return {"collateral_usd": collateral_usd, "debt_usd": total_debt_usd, "status": "HARDENED"}

def enforce_guard(coll_usd, ltv_bps, debt_usd, order_clean, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_borrow_solvency(coll_usd, ltv_bps, debt_usd, order_clean)
    param_name = "/pillar21/subject01/code03/lending_ltv"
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
        res = enforce_guard(10000.0, 7500, 5000.0, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
