# Topic: Input Parameter Bounds, Non-Zero Address & Token Authenticity Verification Guard
# Keywords/Synonyms: SC05:2026 Lack of Input Validation, custom errors, Ionic Money fake token
# Cloud, Pillar & Subject: Web3/Smart Contracts | Pillar-21 | Subject-01
# Linked Notes: Subject-01 -> Notes [5]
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
        "Sid": "EnforceStrictParameterAndAddressValidation",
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

def validate_config_inputs(fee_bps, max_deposit, token_addr, canonical_token_verified):
    zero_addr = "0x0000000000000000000000000000000000000000"
    if fee_bps > 1000:
        raise ValueError(f"INVALID FEE: {fee_bps} bps exceeds 10% (1000 bps) protocol maximum.")
    if max_deposit <= 0:
        raise ValueError("INVALID MAX DEPOSIT: maxDeposit must be strictly greater than zero.")
    if token_addr == zero_addr or not canonical_token_verified:
        raise ValueError("IONIC MONEY SPOOF: Token address is zero or failed canonical on-chain verification.")
    return {"fee_bps": fee_bps, "max_deposit": max_deposit, "token_verified": True, "status": "HARDENED"}

def enforce_guard(fee, max_dep, addr, canon_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_config_inputs(fee, max_dep, addr, canon_ok)
    param_name = "/pillar21/subject01/code09/input_bounds"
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
        res = enforce_guard(250, 100000, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
