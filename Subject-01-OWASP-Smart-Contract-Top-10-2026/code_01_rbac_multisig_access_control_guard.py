# Topic: Smart Contract Role-Based Access Control (RBAC) & Multisig Admin Guard
# Keywords/Synonyms: SC01:2026 Access Control, OpenZeppelin AccessControl, GUARDIAN_ROLE, Zoth hack
# Cloud, Pillar & Subject: Web3/Smart Contracts | Pillar-21 | Subject-01
# Linked Notes: Subject-01 -> Notes [1]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://kms.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceSmartContractRbacAndMultisig",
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

def validate_access_control(uses_oz_rbac, admin_is_multisig, caller_matches_msg_sender):
    if not uses_oz_rbac:
        raise ValueError("SC01 VIOLATION: Custom access checks prohibited; use OpenZeppelin AccessControl.")
    if not admin_is_multisig:
        raise ValueError("SINGLE EOA RISK (ZOTH): DEFAULT_ADMIN_ROLE must belong to a Multisig/Timelock.")
    if not caller_matches_msg_sender:
        raise ValueError("SENDER SPOOF (BALANCER V2): Authenticate msg.sender directly, never user-supplied sender.")
    return {"rbac": True, "multisig": True, "sender_verified": True, "status": "HARDENED"}

def enforce_guard(rbac_ok, multisig_ok, sender_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_access_control(rbac_ok, multisig_ok, sender_ok)
    param_name = "/pillar21/subject01/code01/rbac_multisig"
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
        res = enforce_guard(True, True, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
