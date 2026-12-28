# Verification and acceptance

The comparison baseline is tag `v0.1.2` at
`b5c17d8ee950760d5e426936ba85d9be127ca52a`. The machine-readable
[obligations](obligations.json) link requirements to production entry points,
tests, properties, assumptions and outstanding exceptions. Each result applies
to the source revision and tool versions recorded by its runner.

## Scope of the evidence

The verification suite runs as a required release gate and produces a
revision-matched evidence archive (`masque-verification-<sha>.tar.gz`). Counts
of solver queries, theorems, and harnesses apply to the recorded revision and
within the declared model boundaries below; paired Linux performance and manual
specification review remain separate acceptance inputs.

| Model or check | What a pass establishes | Open obligations |
| --- | --- | --- |
| Lean lifecycle | Safety of the specified transitions, conditional rank decrease, and local-only eventual release via `idleTimeout`, `closeResponse`, `serialize`, and `accept`. The one-stream projection is compared with Rust BFS edges. Reverse reachability gives every reachable state both a full release path and a peer-free local release path. | The two-stream BFS and rank theorem model single-stream cleanup plus local drain and omit shared connection/shard budgets and connection shutdown composition. |
| Lean intervals | Membership preservation and canonical sorted disjoint output for left-scan merging (`mergeSorted`), `Array` `partitionPoint` lookup (`containsInterval`), two-cursor intersection (`intersectTwoCursor`), and two-cursor subtraction (`subtractTwoCursor`), including concrete collapsing of `[(1,100),(2,5),(20,30)]`. | Models operate over `Nat` rather than bounded `u32`/`u128` (`checked_add_one`/`checked_sub_one` boundary saturation is checked by Kani for bounded-range inputs) and assume start-sorted input lists rather than proving `sort_unstable_by`. |
| Lean DNS cache | 26 unbounded theorems over RFC 2181 §8 high-bit TTL zeroing, RFC 8484 §5.1 DoH HTTP `Age` subtraction before ceiling clamping, RFC 2308 §2.2/§3/§5 SOA zone-ancestry-gated negative TTL folding, arbitrary-trace `LruModel` well-formedness, expiry, zero-TTL invalidation, tail eviction, and fail-closed dual-stack fast-path gating. | Models the abstract MRU-at-head list and `Nat` timestamps rather than arena pointers; lockstep equivalence to production `LruTable` (bounded `max_entries <= 2`, 3 ops) and `resolve_cached_dual_stack` is checked by Kani. |
| Lean ownership and chunks | Algebraic identities for indices, leases, budget addition, abstract publication and list folds. | The fold identity omits incremental CapsuleDecoder state. Prefix and rollback identities omit process effects and deployment failure. |
| Tamarin | Reachable event sequences and six guard-relaxation controls in a closed rule system. TLS completion, issued tuples and slot ownership are supplied as facts. | No public network, attacker knowledge, cryptographic equations or changing certificate membership. Certificate verification is a trusted event. ECH epochs describe a hypothetical context replacement. Production installs ECH at startup and retains it on SIGHUP. |
| Z3 | Arithmetic on the declared integer domains, including the conditional IV collision bound and two-level DNS concurrency permit accounting. | Solver pairs include definition checks. Deployment timing, concurrent multi-budget composition and the production entropy source require separate evidence. |
| Kani | Bounded production functions under the inputs and stubs in each harness. | Four two-key timer harnesses cover earlier and later replacement, root removal and expiry. The target GSO harness checks minimum segment size, tail shape and total payload. It omits full QUIC batch and control-buffer paths. Five `uring` harnesses cover `user_data` round-trip/disjointness, `ProvidedBufRing` bounds across ring sizes `{64, 128, 512}`, two-phase symbolic transitions on a two-slot send pool, generation isolation on target receives, and teardown storage reclamation. The Retry round-trip harness uses four address-family layouts with 1, 8, 16 and 20 symbolic CID bytes. Native codec tests cover all 80 family/length pairs. Binding controls change the source IP or listener port. AEAD is outside the harness. The DNS wire harnesses cover 0–12 byte response headers, single-label A/AAAA query-to-question round-trips with 0–17 byte RDATA bounds, 0–4 byte compressed name bounds, bounded answer snapshot completeness, and CNAME cycle/depth bounds; DNS resolver harnesses prove family partitioning over 0–3 addresses from two V4/V6 pairs, truncated-response upstream failover, truncation preservation when UDP-to-TCP fallback fails or times out, fail-closed dual-stack combination via production `combine_dual_stack_decision`, and the bounded two-level `PermitAccounting` state machine coupled to production `permit_release_timing` (real Tokio `OwnedSemaphorePermit` drop-on-cancel and `spawn_blocking` retention remain verified by runtime tests). The IP extension-chain, ICMP-error, and ICMP Packet Too Big synthesis harnesses cover bounded packet lengths (up to 56, 96, and 64 prefix / 96 encoded bytes respectively), RFC 4443 §2.4(e.2) ICMPv6 Redirect (type 137) exclusion across extension-header chains, total panic-freedom of `encode_packet_too_big` over arbitrary raw plan fields and slice bounds, and RFC 1071 chunk invariance (up to 8 bytes); the policy harnesses verify canonical union, intersection, two-interval subtraction, `::ffff:0:0/96` carve-out, CONNECT-IP scope rules (including RFC 9484 ICMP exceptions, family intersection, and the 256-route capacity check), account protocol gates, monotonic two-reload `next_revocation_epoch` + `account_still_authorized` transitions, 3-layer CIDR/port narrowing, bidirectional CONNECT-IP egress/ingress enforcement (including RFC 9484 §6 quoted router ICMP errors), quota admission/release bounds, shared `account_id` cap consistency, and CONNECT-IP effective MTU (`validated_h3_ip_mtu` clamped by active `PathStats::pmtu` against unvalidated probe candidates, `validated_forwarding_h3_ip_mtu` bounding migrated forwarding to `verified_inner_mtu` / `verified_outer_mtu` / 1200-byte baseline, plus `effective_quic_write_caps` / `migrated_ordinary_outer_udp_cap` / `migrated_send_outer_udp_cap` / `max_dgram_payload_for_outer_udp_cap` capping ordinary QUIC serialization and `BufferTooShort` fallbacks on migrated paths with front_probe_cap allowing extra space only for the next DATAGRAM ordinal) / DPLPMTUD ceiling (`max_probable_h3_ip_mtu`) / 3-state IPv6 minimum-MTU classification (`classify_h3_ipv6_mtu` with symbolic `PathMtuValidation` blocking unverified migrated paths from `ConfirmedSufficient`) / migrated-path probe evaluator and timer progress (`evaluate_migrated_probe_step`, `migrated_probe_loss_window_ms`, `advance_probe_recheck_deadline_us`) / RFC 9484 §7.2 IPv6 termination / `H2IpDrainState` / DPLPMTUD migration bounds / ICMP PTB token-bucket rate limiting, and `CONNECT-UDP Bind` request classification (`classify_udp_request`), family/public-address selection (`select_bind_families`), bounded context table transitions (`UdpBindContextTable`), and coalesced HTTP/2 batch close-purge / reservation reclamation (`BoundDatagramBatchCursor`), alongside HTTP/2 buffered write conservation (`WriteBufferCore`), batched flow-control release conservation (`FlowReleaseAccumulator`), and `masque-wire` capsule, datagram codec, SF boolean/port header, and `*/*` URI harnesses. Capsule harnesses omit decoder transitions. |
| Adapters | Real HTTP tests exercise selected stream errors, per-datagram observations, and sibling isolation. Loom checks selected schedules, including four-word cache publications and `WakeState` Dekker wakeups. | Routing covers delta eviction and admissions exercise same- and different-bucket transfers with a deterministic hash. Per-account quotas cover Basic per-listener isolation, explicit cross-listener `SharedBasic` (`account_id`), and sibling caps. `H2IpDrainState` checks both `control_open`/`ptb_open` closure orderings against concurrent TUN return arrivals. `WakeState` covers single/two producers, concurrent auth-reload generation notifications, and unconditional shutdown at `max_threads=3`, `preemption_bound=2`. Unbounded weak memory and arbitrary runtime schedules remain open. |

## Running the checks

```sh
scripts/check.sh full
python3 verification/replay.py z3
python3 verification/replay.py all
```

The ordinary quality job runs the syntax inventory, obligation and guard
checks, native table comparison with independent mutants, BFS, differential
tests and Loom. The formal workflow runs on changes to the covered paths,
on the default branch and weekly. A new revision of a PR cancels the previous
PR run. The release workflow reuses successful formal evidence from the
default branch for the exact release commit. If that evidence is unavailable,
the release workflow calls the reusable formal workflow.
The scheduled workflow runs longer fuzzing and Linux TUN checks. The formal
workflow runs Rust ASan and resource pressure. The native UBSan job enumerates
instrumented BoringSSL C/C++ objects.
The ABI matrix compares Linux UAPI with Rust libc for GNU and musl on both
aarch64 and x86_64. The socket message header offsets also come from native kernel BTF. Each job records its own target. To reproduce the arm64 Linux build-std exception, export `RUSTC_WRAPPER="$PWD/verification/asan-rustc.sh"` and use the pinned ASan workflow command with target `aarch64-unknown-linux-gnu`. The wrapper removes instrumentation only from compiler_builtins on that target. The x86_64 CI job applies its sanitizer flags to the build-std invocation.

The [unsafe inventory](unsafe.tsv) records location, enclosing item, syntactic
configuration, consumer and adjacent contract for every first-party source
site. Its [coverage index](site-coverage.json) explains which tests apply and
which foreign or OS contracts remain trusted. Site coverage includes test
and probe code. Dependency sources, compiler macro expansions, and
platform branches that are absent at runtime require separate evidence.

To update the inventory, run the inventory command below with `list` in
place of `check`, review the output and replace `verification/unsafe.tsv`.

```sh
cargo run --locked --quiet --manifest-path verification/inventory/Cargo.toml -- check
python3 verification/check_matrix.py
python3 verification/alignment.py
cargo test --locked --manifest-path verification/rust/Cargo.toml --features concurrency
```

## Bounds and replay

- `Z3 5.4.1` checks a satisfiable domain followed by an unsatisfiable negation for each obligation (`qsid.smt2`: 1, `limits.smt2`: 11, `timeouts.smt2`: 3).
- Lean 4.36.0 uses the standard library and an exact compiler commit. The runner rejects unexpected axioms, missing theorem audits and compilation warnings. It also executes the Lean transition function and compares all non-stuttering edges at every reachable one-stream projection from the Rust BFS.
- The Kani wire group checks CONNECT-IP framing for symbolic stream IDs
  and 0–8 payload bytes. The batch group checks that an H3 flush consumes
  0–64 staged slots once across success, partial progress, backpressure and
  error cases. It also checks H2 UDP descriptor retention with one live entry
  and capacities 1–8192. Kernel delivery, allocator internals and scheduling
  latency remain outside these bounds.
- Kani 0.68.0 with CBMC 6.11.0 uses nightly-2026-08-21. Each harness declares its actual bound in source. The timer harnesses use two concrete heap entries, force both swap directions, and check cancellation and expiration at a symbolic time under a two-slot position-map contract. The release heap uses FxHashMap. The GSO harness uses the production 16-datagram constant and models a successful prefix, EMSGSIZE fallback, WouldBlock and receive truncation. Crypto, entropy, time and kernel internals remain outside those proofs.
- The `uring` teardown harness uses the production `RingRequests` reclaim predicate with symbolic request counts, poll and multishot receive flags, and independent results from both buffer unregistrations. It also checks that one canceled target receive requires a terminal CQE for its current generation. The harness also checks that registered fixed files can be unregistered only after the tracked requests retire, independently of buffer unregistration. Kernel completion delivery and unregister semantics are trusted inputs. The Linux CONNECT-IP policy script checks immediate restart on the same listener.
- Tamarin 1.12.0 uses Maude 3.5.1. Closed-state trace lemmas have no explicit trace cutoff; `retry_net_binding` uses a Dolev-Yao symmetric-encryption public-network model, `no_resurrection_after_restore` models monotonic revocation epochs across disable-then-restore reloads, and `dns_cache_preserves_caller_policy` checks that shared DNS cache hits always re-check caller policy before dialing (anchored to `ResolvedTarget::from_snapshot`). Counterfactual searches use breadth-first search with depth bound 20. Method-scoped Rust syntax and textual symbolic premise checks force review when a production anchor or symbolic premise changes. Tier 1 checks fingerprints of the Lean step and Rust BFS projections. Update those fingerprints only after replaying the executable comparison. Run `python3 verification/mutations.py` for disposable production and Lean mutation controls.
- The lifecycle BFS uses two streams with two distinct datagrams each. Reverse reachability establishes both an available release path and a peer-free local release path via `idleTimeout` and kernel drain.
- Loom 0.7.2 checks one cache reader and one writer, four digest words, one publication or test-only expiration and at most two preemptions. Routing, migration, per-account tunnel quotas, and `ForwardedTunBatch` cross-shard permit conservation allow up to three threads with two preemptions. The cache fence argument is recorded next to the production code. Loom's memory model, unsupported synchronization operations and scheduler limits constrain these experiments. Runtime tests separately exercise cancellation, channels, and worker permits.
- `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance"` applies to the interpreted paths. ASan compiler artifacts and UBSan C/C++ translation units are reported separately. Miri does not execute arbitrary native TLS or kernel syscalls.

For offline replay, cache Cargo dependencies for both workspace and validation
manifests and run `cargo kani setup` while connected. Install the pinned
binaries first. Archive digests are in [SHA256SUMS](SHA256SUMS), including the Kani installer crate and its platform-specific bundles containing CBMC. For Linux arm64, the manifest pins the Maude 3.5.1 source archive at the release tag’s commit. Cache it as `Maude-3.5.1-source-7269fc720072a2cd8b7222736721ba26dd3752b2.tar.gz` before building. A native arm64 build and its dependencies still require local validation. [Maude source archive](https://codeload.github.com/maude-lang/Maude/tar.gz/7269fc720072a2cd8b7222736721ba26dd3752b2) Set `LEAN`
when the pinned binary is outside PATH. Individual stages are `z3`, `lean`,
`kani` and `tamarin`. On a clean matching source revision run:

```sh
python3 verification/replay.py all --report /tmp/masque-replay.json
python3 verification/bundle.py /tmp/masque-evidence /tmp/masque-replay.json /tmp/revision-matched-gate-results
```

The release archive includes verification inputs, tool versions, source SHA,
checksums, declared bounds and trusted components. It requires the matching
source checkout and cached tools. Hosted Kani runs in separate wire, Retry,
policy, batch, timer and uring jobs. Replay requires every group report to match the
checked-out revision and include its full harness set. Local replay runs the
same groups using the installed toolchain. Performance acceptance uses the independent
[paired Linux benchmark](../docs/performance.md). Inconclusive metrics remain
open. Independent specification review is a separate acceptance decision.

## Reading concurrent results

For the cache, a reader that accepts an even sequence starts with an acquire
load of the published generation. If any relaxed payload load observes a
later writer, the release/acquire fence pair orders that writer's odd marker
before the reader's final sequence check. Atomic coherence prevents that
check from accepting the previous even value. The writer mutex serializes
publishers. At exhaustion the sequence remains odd and readers use the
locked path. The test-only expiry publisher writes the timestamp and leaves
the digest in place. A torn snapshot and a changed authentication result are
separate properties. The bounded runs assert snapshot consistency.

Loom 0.7.2 models sequentially consistent loads and stores as acquire/release
and omits some C11 load-buffering executions. Its SeqCst fence is modeled.
See the [upstream limitations](https://github.com/tokio-rs/loom#unsupported-features).
