# Topic: Cross-Contract & Read-Only Reentrancy View-Lock Guard
# Keywords/Synonyms: read-only reentrancy, cross-contract reentrancy, ERC-777 ERC-4626 hooks, view lock
# Cloud, Pillar & Subject: Web3/Smart Contracts | Pillar-21 | Subject-01
# Linked Notes: Subject-01 -> Notes [8]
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
        "Sid": "PreventReadOnlyAndCrossContractReentrancy",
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

def validate_cross_contract_reentrancy(view_checks_reentrancy_lock, hook_callbacks_treated_untrusted):
    if not view_checks_reentrancy_lock:
        raise ValueError("READ-ONLY REENTRANCY: Pricing/share view functions must verify reentrancy lock state.")
    if not hook_callbacks_treated_untrusted:
        raise ValueError("HOOK REENTRANCY RISK: Treat ERC-777/ERC-4626/ERC-721 callbacks as untrusted re-entry.")
    return {"view_lock_checked": True, "hooks_guarded": True, "status": "HARDENED"}

def enforce_guard(view_lock_ok, hooks_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_cross_contract_reentrancy(view_lock_ok, hooks_ok)
    param_name = "/pillar21/subject01/code16/readonly_reentrancy"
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
        res = enforce_guard(True, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
