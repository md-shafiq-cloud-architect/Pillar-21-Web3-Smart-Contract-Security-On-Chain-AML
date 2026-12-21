![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# MASTER INDEX — Pillar-21-Web3-Smart-Contract-Security-On-Chain-AML

| Subject | Code File | Linked Notes | Primary Security Control |
| :--- | :--- | :--- | :--- |
| `Subject-01` | [`code_01_rbac_multisig_access_control_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_01_rbac_multisig_access_control_guard.py) | `[1]` | Smart Contract RBAC & Multisig Admin Guard |
| `Subject-01` | [`code_02_hook_callback_caller_verification_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_02_hook_callback_caller_verification_guard.py) | `[1]` | Uniswap V4 Hook & Callback Caller Verification Guard |
| `Subject-01` | [`code_03_lending_collateral_ltv_invariant_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_03_lending_collateral_ltv_invariant_guard.py) | `[2]` | Lending Collateral Solvency & Ghost-Collateral Guard |
| `Subject-01` | [`code_04_amm_pool_invariant_collapse_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_04_amm_pool_invariant_collapse_guard.py) | `[2]` | AMM Pool Invariant Collapse & Strategy Cap Guard |
| `Subject-01` | [`code_05_oracle_staleness_and_round_check_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_05_oracle_staleness_and_round_check_guard.py) | `[3]` | Price Oracle Staleness & Round Completeness Guard |
| `Subject-01` | [`code_06_multi_source_twap_outlier_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_06_multi_source_twap_outlier_guard.py) | `[3]` | Multi-Source TWAP & Spot Reserve Ban Guard |
| `Subject-01` | [`code_07_flash_loan_single_block_rate_limit_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_07_flash_loan_single_block_rate_limit_guard.py) | `[4]` | Flash Loan Same-Block Rate Limit & Snapshot Voting Guard |
| `Subject-01` | [`code_08_slippage_cap_and_dynamic_fee_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_08_slippage_cap_and_dynamic_fee_guard.py) | `[4]` | Transaction Slippage Cap & Dynamic Surge Fee Guard |
| `Subject-01` | [`code_09_parameter_bounds_and_zero_address_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_09_parameter_bounds_and_zero_address_guard.py) | `[5]` | Parameter Bounds, Non-Zero Address & Token Authenticity Guard |
| `Subject-01` | [`code_10_cross_chain_nonce_replay_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_10_cross_chain_nonce_replay_guard.py) | `[5]` | EIP-712 Signature Deadline, Nonce & ChainId Replay Guard |
| `Subject-01` | [`code_11_safe_erc20_return_and_pull_payment_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_11_safe_erc20_return_and_pull_payment_guard.py) | `[6]` | SafeERC20 Return Verification & Pull-Payment Guard |
| `Subject-01` | [`code_12_arbitrary_router_allowlist_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_12_arbitrary_router_allowlist_guard.py) | `[6]` | Arbitrary External Router Allowlist & Callback Lock Guard |
| `Subject-01` | [`code_13_conservative_share_rounding_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_13_conservative_share_rounding_guard.py) | `[7]` | Protocol-Favorable Share Rounding & 1e18 Scaling Guard |
| `Subject-01` | [`code_14_first_depositor_inflation_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_14_first_depositor_inflation_guard.py) | `[7]` | ERC-4626 First-Depositor Inflation & Virtual Offset Guard |
| `Subject-01` | [`code_15_reentrancy_lock_and_cei_order_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_15_reentrancy_lock_and_cei_order_guard.py) | `[8]` | ReentrancyGuard (nonReentrant) & CEI Order Guard |
| `Subject-01` | [`code_16_read_only_reentrancy_lock_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_16_read_only_reentrancy_lock_guard.py) | `[8]` | Cross-Contract & Read-Only Reentrancy View-Lock Guard |
| `Subject-01` | [`code_17_solidity_unchecked_and_bitshift_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_17_solidity_unchecked_and_bitshift_guard.py) | `[9]` | Solidity Unchecked Block & Move Bit-Shift Overflow Guard |
| `Subject-01` | [`code_18_safe_downcast_and_muldiv_overflow_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_18_safe_downcast_and_muldiv_overflow_guard.py) | `[9]` | SafeCast Integer Downcasting & MulDiv Overflow Guard |
| `Subject-01` | [`code_19_proxy_initializer_disable_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_19_proxy_initializer_disable_guard.py) | `[10]` | Upgradeable Proxy Atomic Init & _disableInitializers() Guard |
| `Subject-01` | [`code_20_eip1967_storage_slot_and_timelock_guard.py`](./Subject-01-OWASP-Smart-Contract-Top-10-2026/code_20_eip1967_storage_slot_and_timelock_guard.py) | `[10]` | EIP-1967 Storage Slot Collision & Upgrade Timelock Guard |
