![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01: OWASP Smart Contract Top 10: 2026

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Repository:** `Pillar-21-Web3-Smart-Contract-Security-On-Chain-AML`  
**Verified Source Notes:** `Subject-01 -> Notes [1..10]`

---

## [`code_01_rbac_multisig_access_control_guard.py`](./code_01_rbac_multisig_access_control_guard.py) — Smart Contract RBAC & Multisig Admin Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Enforces OpenZeppelin AccessControl role separation, assigns DEFAULT_ADMIN_ROLE to a Multisig/Timelock (mitigating Zoth), and authenticates msg.sender directly (mitigating Balancer V2).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** export CLOUD_ACCOUNT_ID='123456789012'; pass rbac_ok=True, multisig_ok=True, sender_ok=True.
* **2. Tightening vs. Relaxation:** Tighten with Foundry/Echidna invariant tests proving no EOA can claim admin or drain funds.
* **3. Live Execution & Verification:** `python3 code_01_rbac_multisig_access_control_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and trigger GUARDIAN_ROLE pause if unauthorized role grants appear.

---

## [`code_02_hook_callback_caller_verification_guard.py`](./code_02_hook_callback_caller_verification_guard.py) — Uniswap V4 Hook & Callback Caller Verification Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Validates that hook callbacks (e.g., beforeSwap) originate strictly from the trusted PoolManager address (mitigating Cork Protocol) and emit audit events.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass sender=pm, manager=pm, and event_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten all hook and flash-loan entry points with explicit on-chain caller allowlists.
* **3. Live Execution & Verification:** `python3 code_02_hook_callback_caller_verification_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revert any callback invoked by an unverified address.

---

## [`code_03_lending_collateral_ltv_invariant_guard.py`](./code_03_lending_collateral_ltv_invariant_guard.py) — Lending Collateral Solvency & Ghost-Collateral Guard
**Linked Source Notes:** `Subject-01 -> Notes [2]`

### Architect X-Ray
Enforces USD collateral LTV solvency invariants and clears cancelled/failed orders so ghost collateral cannot be borrowed against (mitigating Abracadabra).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass coll_usd=10000.0, ltv_bps=7500, debt_usd=5000.0, and order_clean=True.
* **2. Tightening vs. Relaxation:** Tighten with formal verification of solvency invariants across every deposit, borrow, and liquidation transition.
* **3. Live Execution & Verification:** `python3 code_03_lending_collateral_ltv_invariant_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and pause borrowing if total debt approaches collateral limits.

---

## [`code_04_amm_pool_invariant_collapse_guard.py`](./code_04_amm_pool_invariant_collapse_guard.py) — AMM Pool Invariant Collapse & Strategy Cap Guard
**Linked Source Notes:** `Subject-01 -> Notes [2]`

### Architect X-Ray
Prevents stableswap/AMM invariant collapse to zero under extreme liquidity skews (mitigating Yearn Finance yETH) and enforces initial strategy TVL caps.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass inv_d=1000000, min_floor=1000, and cap_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten solver convergence checks to revert if iterative pool math approaches zero product.
* **3. Live Execution & Verification:** `python3 code_04_amm_pool_invariant_collapse_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and halt LP minting if pool invariant D drops abruptly.

---

## [`code_05_oracle_staleness_and_round_check_guard.py`](./code_05_oracle_staleness_and_round_check_guard.py) — Price Oracle Staleness & Round Completeness Guard
**Linked Source Notes:** `Subject-01 -> Notes [3]`

### Architect X-Ray
Verifies Chainlink/Pyth latestRoundData() answers are strictly positive, round-complete, and within MAX_DELAY staleness bounds.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass price=3250.50, age_sec=120, max_delay=3600, and round_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten MAX_DELAY to <= 900 seconds for volatile assets and check sequencer uptime feeds on L2s.
* **3. Live Execution & Verification:** `python3 code_05_oracle_staleness_and_round_check_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and fail closed on borrowing/liquidations when feeds go stale.

---

## [`code_06_multi_source_twap_outlier_guard.py`](./code_06_multi_source_twap_outlier_guard.py) — Multi-Source TWAP & Spot Reserve Ban Guard
**Linked Source Notes:** `Subject-01 -> Notes [3]`

### Architect X-Ray
Bans raw AMM pair reserve spot pricing (mitigating NGP Token), enforces >= 1800s TWAP windows, and trips circuit breakers on > 10% cross-oracle deviation.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass raw_spot=False, twap_sec=3600, and dev_pct=1.2 into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten median aggregation across >= 3 independent deep-liquidity price sources.
* **3. Live Execution & Verification:** `python3 code_06_multi_source_twap_outlier_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and trip the oracle circuit breaker on sudden price divergence.

---

## [`code_07_flash_loan_single_block_rate_limit_guard.py`](./code_07_flash_loan_single_block_rate_limit_guard.py) — Flash Loan Same-Block Rate Limit & Snapshot Voting Guard
**Linked Source Notes:** `Subject-01 -> Notes [4]`

### Architect X-Ray
Blocks multiple deposit/withdraw loops within the same block (mitigating Bunni) and requires ERC20Votes past-block checkpoints instead of spot balances.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ops_cnt=1, snap_ok=True, and hold_blks=2 into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten high-value vaults with multi-block cooldowns and flash-loan-resistant snapshot governance.
* **3. Live Execution & Verification:** `python3 code_07_flash_loan_single_block_rate_limit_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and reject same-block multi-cycle liquidity extraction.

---

## [`code_08_slippage_cap_and_dynamic_fee_guard.py`](./code_08_slippage_cap_and_dynamic_fee_guard.py) — Transaction Slippage Cap & Dynamic Surge Fee Guard
**Linked Source Notes:** `Subject-01 -> Notes [4]`

### Architect X-Ray
Caps trade slippage <= 200 bps, limits single-trade pool impact <= 20%, and activates volatility-scaled dynamic fees against flash-loan distortion.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass slip_bps=50, pool_pct=5.0, and dyn_fee=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten slippage limits to <= 50 bps on stable pairs and scale fees quadratically with trade size.
* **3. Live Execution & Verification:** `python3 code_08_slippage_cap_and_dynamic_fee_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revert swaps exceeding configured slippage or pool impact bounds.

---

## [`code_09_parameter_bounds_and_zero_address_guard.py`](./code_09_parameter_bounds_and_zero_address_guard.py) — Parameter Bounds, Non-Zero Address & Token Authenticity Guard
**Linked Source Notes:** `Subject-01 -> Notes [5]`

### Architect X-Ray
Enforces strict bounds on protocol fees (<= 10%), non-zero addresses, and canonical on-chain token verification (mitigating Ionic Money).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass fee=250, max_dep=100000, addr=USDC_ADDR, and canon_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten admin setters with custom errors and on-chain registry verification for all collateral tokens.
* **3. Live Execution & Verification:** `python3 code_09_parameter_bounds_and_zero_address_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and delist unverified collateral tokens immediately.

---

## [`code_10_cross_chain_nonce_replay_guard.py`](./code_10_cross_chain_nonce_replay_guard.py) — EIP-712 Signature Deadline, Nonce & ChainId Replay Guard
**Linked Source Notes:** `Subject-01 -> Notes [5]`

### Architect X-Ray
Validates EIP-712 chainId matching, single-use nonces, and expiration timestamps to prevent cross-chain and signature replay attacks.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass chain_ok=True, nonce_used=False, and expired=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten EIP-712 domain separators to bind verifyingContract, chainId, and short deadlines.
* **3. Live Execution & Verification:** `python3 code_10_cross_chain_nonce_replay_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and invalidate compromised signer nonces immediately.

---
## [`code_11_safe_erc20_return_and_pull_payment_guard.py`](./code_11_safe_erc20_return_and_pull_payment_guard.py) — SafeERC20 Return Verification & Pull-Payment Guard
**Linked Source Notes:** `Subject-01 -> Notes [6]`

### Architect X-Ray
Wraps token transfers in OpenZeppelin SafeERC20 to prevent silent failures and enforces pull-over-push withdrawal patterns.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass safe_ok=True, ret_ok=True, and pull_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten payout functions to use pull-based user claims instead of unbounded push loops.
* **3. Live Execution & Verification:** `python3 code_11_safe_erc20_return_and_pull_payment_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revert any transfer returning false or empty error data.

---

## [`code_12_arbitrary_router_allowlist_guard.py`](./code_12_arbitrary_router_allowlist_guard.py) — Arbitrary External Router Allowlist & Callback Lock Guard
**Linked Source Notes:** `Subject-01 -> Notes [6]`

### Architect X-Ray
Restricts external router/aggregator calls to a vetted allowlist (mitigating Arcadia Finance) and locks privileged setters during callbacks.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass router=ROUTER_ADDR, allowlist=[ROUTER_ADDR], and cb_locked=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten router registries to governance-approved contracts with transient storage callback locks.
* **3. Live Execution & Verification:** `python3 code_12_arbitrary_router_allowlist_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revoke unapproved router addresses immediately.

---

## [`code_13_conservative_share_rounding_guard.py`](./code_13_conservative_share_rounding_guard.py) — Protocol-Favorable Share Rounding & 1e18 Scaling Guard
**Linked Source Notes:** `Subject-01 -> Notes [7]`

### Architect X-Ray
Enforces rounding UP on debt/share burns and rounding DOWN on asset payouts/mints (mitigating zkLend) using 1e18 fixed-point scaling.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass burn_up=True, pay_down=True, and scaled_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten arithmetic tests with Foundry differential fuzzing verifying zero free-value extraction.
* **3. Live Execution & Verification:** `python3 code_13_conservative_share_rounding_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and halt vault share conversions on rounding invariant drift.

---

## [`code_14_first_depositor_inflation_guard.py`](./code_14_first_depositor_inflation_guard.py) — ERC-4626 First-Depositor Inflation & Virtual Offset Guard
**Linked Source Notes:** `Subject-01 -> Notes [7]`

### Architect X-Ray
Protects vaults against first-depositor share inflation using virtual shares/assets offsets (>= 1000) and reverts zero-share mints.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass offset=1000000, zero_rev=True, and inv_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten initial vault deployment with dead-share seeding and OpenZeppelin ERC4626 decimals offset.
* **3. Live Execution & Verification:** `python3 code_14_first_depositor_inflation_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and block deposits that mint zero shares.

---

## [`code_15_reentrancy_lock_and_cei_order_guard.py`](./code_15_reentrancy_lock_and_cei_order_guard.py) — ReentrancyGuard (nonReentrant) & CEI Order Guard
**Linked Source Notes:** `Subject-01 -> Notes [8]`

### Architect X-Ray
Enforces OpenZeppelin ReentrancyGuard and strict Checks-Effects-Interactions state updates prior to external calls (mitigating GMX).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass lock_ok=True, cei_ok=True, and audit_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with EIP-1153 transient storage reentrancy locks and mandatory audits on every patch.
* **3. Live Execution & Verification:** `python3 code_15_reentrancy_lock_and_cei_order_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and pause order execution if reentrancy anomalies trigger.

---

## [`code_16_read_only_reentrancy_lock_guard.py`](./code_16_read_only_reentrancy_lock_guard.py) — Cross-Contract & Read-Only Reentrancy View-Lock Guard
**Linked Source Notes:** `Subject-01 -> Notes [8]`

### Architect X-Ray
Protects external pricing/share view functions against read-only reentrancy and treats ERC-777/ERC-4626 hooks as untrusted re-entry vectors.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass view_lock_ok=True and hooks_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten external view functions to expose and check reentrancy lock status before returning NAV/prices.
* **3. Live Execution & Verification:** `python3 code_16_read_only_reentrancy_lock_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and block downstream protocols from reading mid-call vault state.

---

## [`code_17_solidity_unchecked_and_bitshift_guard.py`](./code_17_solidity_unchecked_and_bitshift_guard.py) — Solidity Unchecked Block & Move Bit-Shift Overflow Guard
**Linked Source Notes:** `Subject-01 -> Notes [9]`

### Architect X-Ray
Mandates Solidity >= 0.8.0 checked math, bans unchecked blocks on user inputs, and enforces left bit-shift bounds (mitigating Cetus).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass sol_ok=True, unchk_user=False, shift_val=pow(2, 128), and max_bound=pow(2, 192).
* **2. Tightening vs. Relaxation:** Tighten Move/Rust and Solidity math libraries with formal overflow proofs on all bit-shift operations.
* **3. Live Execution & Verification:** `python3 code_17_solidity_unchecked_and_bitshift_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revert transactions exceeding safe bit-shift thresholds.

---

## [`code_18_safe_downcast_and_muldiv_overflow_guard.py`](./code_18_safe_downcast_and_muldiv_overflow_guard.py) — SafeCast Integer Downcasting & MulDiv Overflow Guard
**Linked Source Notes:** `Subject-01 -> Notes [9]`

### Architect X-Ray
Prevents silent truncation when downcasting uint256 to smaller integer types by enforcing OpenZeppelin SafeCast bounds.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass val=pow(10, 18), bits=128, and safecast_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten static analysis (Slither) to fail CI builds on any raw integer downcast without SafeCast.
* **3. Live Execution & Verification:** `python3 code_18_safe_downcast_and_muldiv_overflow_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and reject values exceeding target bit-width limits.

---

## [`code_19_proxy_initializer_disable_guard.py`](./code_19_proxy_initializer_disable_guard.py) — Upgradeable Proxy Atomic Init & _disableInitializers() Guard
**Linked Source Notes:** `Subject-01 -> Notes [10]`

### Architect X-Ray
Calls _disableInitializers() in implementation constructors and initializes ERC1967 proxies atomically (mitigating Kinto Protocol).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass impl_locked=True, atomic_init=True, and mod_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten deployment scripts to verify implementation initialized version == type(uint64).max.
* **3. Live Execution & Verification:** `python3 code_19_proxy_initializer_disable_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and verify no uninitialized proxy remains exposed on-chain.

---

## [`code_20_eip1967_storage_slot_and_timelock_guard.py`](./code_20_eip1967_storage_slot_and_timelock_guard.py) — EIP-1967 Storage Slot Collision & Upgrade Timelock Guard
**Linked Source Notes:** `Subject-01 -> Notes [10]`

### Architect X-Ray
Verifies EIP-1967 storage slot isolation, append-only storage layout compatibility, and >= 24h governance upgrade timelocks.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass eip_ok=True, layout_ok=True, and delay_hr=48 into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten CI with OpenZeppelin Upgrades storage layout checks and >= 48h timelock delays.
* **3. Live Execution & Verification:** `python3 code_20_eip1967_storage_slot_and_timelock_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and cancel queued proxy upgrades failing storage layout audits.

---
