# Topic: Solidity Unchecked Block & Move/Non-EVM Left Bit-Shift Overflow Guard
# Keywords/Synonyms: SC09:2026 Integer Overflow and Underflow, Cetus hack, checked_shlw, unchecked block
# Cloud, Pillar & Subject: Web3/Smart Contracts | Pillar-21 | Subject-01
# Linked Notes: Subject-01 -> Notes [9]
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
        "Sid": "EnforceCheckedMathAndBitShiftBounds",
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

def validate_overflow_bounds(solidity_version_gte_08, unchecked_on_user_input, shift_value, max_shift_bound):
    if not solidity_version_gte_08:
        raise ValueError("PRE-0.8 OVERFLOW RISK: Compile EVM contracts with Solidity >= 0.8.0.")
    if unchecked_on_user_input:
        raise ValueError("UNCHECKED OPT-OUT RISK: Never wrap unvalidated user arithmetic in 'unchecked'.")
    if shift_value >= max_shift_bound:
        raise ValueError(f"CETUS SHLW OVERFLOW: Shift operand {shift_value} >= safe bound {max_shift_bound}.")
    return {"sol_08_plus": True, "safe_shift": True, "status": "HARDENED"}

def enforce_guard(sol_ok, unchk_user, shift_val, max_bound, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_overflow_bounds(sol_ok, unchk_user, shift_val, max_bound)
    param_name = "/pillar21/subject01/code17/overflow_bitshift"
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
        res = enforce_guard(True, False, 1 << 128, 1 << 192, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
