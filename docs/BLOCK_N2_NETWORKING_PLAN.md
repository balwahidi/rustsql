# Block N2 — Production Networking, Host ACLs/CIDR, mTLS, `REPLICATION` Privileges & Cross-Session `LOCK TABLES`

## Scope
Block N2 hardens RustSQL for non-loopback production deployments with zero new dependencies, zero `unsafe` code, and unchanged `CATALOG_FORMAT_VERSION` (V10), `Value` layout (32 B / 8 B align), WAL v1 header (32 B), and `performance_schema` table count (7).

## Design Summary

### 1. `rustsql.auth` V3, Host ACLs/CIDR & `REPLICATION` Privileges (`src/auth.rs`, `src/ast.rs`, `src/parser.rs`)
- **`AUTH_FILE_VERSION` V3 (`3`)** preserves the V1/V2 account array byte-for-byte at the start of the body and appends a trailing `RequireTls` section (count + tagged entries in `BTreeMap` order) only for `version >= 3`. V1/V2 files default accounts to `RequireTls::None` and ignore trailing bytes so legacy version-byte-only downgrade tests remain intact.
- **Legacy V1 conflict checks** trigger strictly for `format_version < AUTH_FILE_VERSION_V2` (`1`). V2 stores skip conflict checks and upgrade to V3 on write.
- **Privilege bit layout:** bit 10 (`1 << 10`) is reserved for Block M1's `Privilege::TRIGGER`. `Privilege::REPLICATION_SLAVE = 1 << 11` and `Privilege::REPLICATION_CLIENT = 1 << 12`. `ALL_OBJECT` covers bits `0..=7` for `db.*`/`db.tbl` grants; global `ALL` covers `ALL_OBJECT | REPLICATION_SLAVE | REPLICATION_CLIENT` for `*.*`. Granting or revoking `SUPER`, `REPLICATION SLAVE`, or `REPLICATION CLIENT` on non-`*.*` targets fails with `1221 / HY000`.
- **Host ACL & CIDR precedence:** IPv4-mapped IPv6 (`::ffff:a.b.c.d`) normalizes to IPv4. Prefix `0` shifts are guarded. Precedence tuple `(tier, specificity, literal_chars, host)` selects strictly one winning account (tier 4 exact IP > tier 3 `localhost` > tier 2 CIDR/netmask > tier 1 LIKE wildcard > tier 0 `%`) with no fallback on wrong password or failed `RequireTls`, and dummy constant-time scramble work on no match.
- **Pure-Rust X.509 DER DN parser:** strictly bounds-checked ASN.1 DER parser extracting `issuer` and `subject` in OpenSSL/MySQL slash notation (`/C=.../CN=...`), failing closed (`None`) on truncation, trailing bytes, invalid UTF-8, or BER indefinite lengths.
- **Contextual SQL grammar:** `REPLICATION`, `SLAVE`, `CLIENT`, `SSL`, `X509`, `NONE`, `ISSUER`, and `SUBJECT` stay contextual keywords (`REQUIRE` was already reserved). `CREATE USER ... [REQUIRE ...]` and `ALTER USER ... [IDENTIFIED BY ...] [REQUIRE ...]` are supported, and processlist redaction stops at `REQUIRE` after password redaction completes.

### 2. Non-Loopback Listeners, Guardrails & mTLS (`src/binary_proto.rs`, `src/protocol.rs`, `src/server.rs`, `src/replication.rs`, `src/metrics_http.rs`, `src/main.rs`)
- New CLI flags & `ServerConfig` options: `--bind-address`, `--replication-bind-address`, `--allow-insecure-non-loopback`, `--tls-ca`, `--tls-require-client-cert`, `--replica-tls-cert`, `--replica-tls-key`. `MetricsHttpServer` remains loopback-only (`127.0.0.1`).
- Guardrails execute before touching `data_dir` or `AccountStore`: non-loopback SQL or replication binds require TLS unless `--allow-insecure-non-loopback`; `--tls-ca` requires `--tls-cert` + `--tls-key`; `--tls-require-client-cert` requires `--tls-ca`; `--replica-tls-cert`/`--replica-tls-key` must be paired and require `--replica-of` + `--replica-tls-ca`.
- `wakeup_connect_addr` translates `0.0.0.0:p -> 127.0.0.1:p` and `[::]:p -> [::1]:p` for clean Windows shutdown across `server.rs`, `replication.rs`, and `metrics_http.rs`.
- `TlsServerConfig::from_pem_*_with_client_ca` uses `WebPkiClientVerifier::builder_with_provider`, calling `.allow_unauthenticated()` when `require_client_cert == false` so `NONE`, `SSL`, and `X509` accounts coexist on one listener.
- Both `protocol.rs` and `replication.rs` extract peer leaf cert DNs **after** reading decrypted application data (`HandshakeResponse41` / `FRAME_CLIENT_AUTH`) so TLS 1.3 post-handshake client certificates are observed.
- Replication listeners authenticate with `REPLICATION SLAVE | SUPER` + host ACL + `RequireTls` and re-verify mid-stream via `verify_replication_unchanged` (catching revocations, password rotations, account drops, and live `ALTER USER ... REQUIRE` tightening). `SHOW REPLICA STATUS` / `SHOW REPLICAS` accept `REPLICATION CLIENT | SUPER`; `START`/`STOP`/`PROMOTE REPLICA` remain `SUPER`-only.

### 3. Cross-Session `LOCK TABLES` / `UNLOCK TABLES` (`src/storage/lock_mgr.rs`, `src/catalog.rs`, `src/session.rs`)
- `TableLockManager` sits at `L_table` strictly above `L0`:
  `L_backup -> L_table -> L0 -> L1 -> L1.5 -> WriteGate -> L2 -> L2.5/L3 -> L4`.
- Four-mode compatibility matrix (`StmtRead`, `StmtWrite`, `TableRead`, `TableWrite`) preserves Stage 6 concurrent row-level DML (`StmtRead` + `StmtWrite` and `StmtWrite` + `StmtWrite` remain compatible).
- Unique monotonic `owner_id` allocated per `Session` from `TableLockManager::alloc_owner_id()`.
- Explicit `LOCK TABLES` expands views recursively to base tables, deduplicates (`READ` -> `WRITE`), acquires in canonical `(db_lower, table_name)` order (deadlock-free), honors `innodb_lock_wait_timeout` (`1205`) and `cancel_flag` (`1317`), and rolls back partial acquisitions on error.
- Same-owner reentrancy enforces `1099 / HY000` (write on `READ`-locked table) and `1100 / HY000` (unlocked table/view while holding explicit locks).
- RAII `ExplicitTableLockGuard` is placed after `active_tx` on `Session` so `L1`/`L0` drop before `L_table`. Released on `UNLOCK TABLES`, subsequent `LOCK TABLES`, `BEGIN`, `START TRANSACTION WITH CONSISTENT SNAPSHOT`, `COM_RESET_CONNECTION`, `Session::reset()`, and `Drop` (disconnect / `KILL CONNECTION`) — **not** on `COMMIT`/`ROLLBACK`.
- Enforced across all 4 statement entry points: `execute_statement`, `execute_one_wire_inner` fast path, `execute_with_params_in_db_and_meta_inner` plan-cache fast path, and `LOAD DATA LOCAL INFILE` (`prepare_load_data_local` + `execute_load_data_until`).

## Verification
- `tests/block_n2_networking_mtls_locks.rs` covers host ACLs/CIDR precedence, `rustsql.auth` V1/V2/V3 compatibility, X.509 DER fail-closed parsing, non-loopback startup guardrails & Windows `0.0.0.0` shutdown, SQL & replication mTLS with embedded test PKI, `REPLICATION SLAVE`/`CLIENT` scoping + live revocation/TLS tightening, real standby mTLS streaming, and cross-session `LOCK TABLES` across all 4 entry points.
