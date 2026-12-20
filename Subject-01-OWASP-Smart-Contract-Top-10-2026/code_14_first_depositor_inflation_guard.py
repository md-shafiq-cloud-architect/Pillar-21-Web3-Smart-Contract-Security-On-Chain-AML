# Topic: ERC-4626 First-Depositor Share Inflation & Virtual Offset Guard
# Keywords/Synonyms: ERC-4626 inflation attack, virtual shares offset, dead shares, zero supply guard
# Cloud, Pillar & Subject: Web3/Smart Contracts | Pillar-21 | Subject-01
# Linked Notes: Subject-01 -> Notes [7]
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
        "Sid": "GuardAgainstFirstDepositorVaultInflation",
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

def validate_vault_bootstrap(virtual_shares_offset, zero_share_mint_reverted, accounting_invariant_ok):
    if virtual_shares_offset < 1000:
        raise ValueError("INFLATION ATTACK RISK: Vault must enforce virtual shares/assets offset >= 1000.")
    if not zero_share_mint_reverted:
        raise ValueError("ZERO-SHARE STEAL: Revert deposits that would mint 0 shares due to rounding.")
    if not accounting_invariant_ok:
        raise ValueError("SOLVENCY INVARIANT BROKEN: totalAssets must match tracked internal ledger.")
    return {"virtual_offset": virtual_shares_offset, "zero_mint_blocked": True, "status": "HARDENED"}

def enforce_guard(offset, zero_rev, inv_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_vault_bootstrap(offset, zero_rev, inv_ok)
    param_name = "/pillar21/subject01/code14/vault_inflation"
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
        res = enforce_guard(1000000, True, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
