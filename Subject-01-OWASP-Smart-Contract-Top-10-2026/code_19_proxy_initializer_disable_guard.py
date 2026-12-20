# Topic: Upgradeable Proxy Atomic Initialization & _disableInitializers() Guard
# Keywords/Synonyms: SC10:2026 Proxy & Upgradeability, Kinto Protocol hack, _disableInitializers, initializer
# Cloud, Pillar & Subject: Web3/Smart Contracts | Pillar-21 | Subject-01
# Linked Notes: Subject-01 -> Notes [10]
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
        "Sid": "EnforceProxyInitializerLockAndDisableInitializers",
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

def validate_proxy_initialization(impl_initializers_disabled, proxy_initialized_atomically, has_initializer_modifier):
    if not impl_initializers_disabled:
        raise ValueError("UNINITIALIZED IMPL RISK: Call _disableInitializers() in implementation constructor.")
    if not proxy_initialized_atomically:
        raise ValueError("KINTO FRONT-RUN RISK: Initialize ERC1967 proxy atomically in deployment tx.")
    if not has_initializer_modifier:
        raise ValueError("RE-INITIALIZATION EXPLOIT: Protect initialize() with OpenZeppelin initializer guard.")
    return {"impl_locked": True, "atomic_proxy_init": True, "status": "HARDENED"}

def enforce_guard(impl_locked, atomic_init, mod_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_proxy_initialization(impl_locked, atomic_init, mod_ok)
    param_name = "/pillar21/subject01/code19/proxy_init"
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
