#!/usr/bin/env python3
"""Run the verification checks using a preinstalled, version-pinned toolchain."""
import argparse
import json
import os
import platform
from pathlib import Path
import re
import subprocess
import sys

if __package__:
    from . import protocol_models
else:
    import protocol_models

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "verification" / "models"


def run(*command, stream=False):
    with subprocess.Popen(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, env={**os.environ, "CARGO_NET_OFFLINE": "true"}) as process:
        lines = []
        for line in process.stdout:
            if stream:
                print(line, end="", flush=True)
            lines.append(line)
        output = "".join(lines)
        code = process.wait()
    if code:
        raise RuntimeError(f"{command[0]} exited {code}\n{output[-3000:]}")
    return output.strip()


def require(output, pattern):
    if not re.search(pattern, output, re.MULTILINE):
        raise RuntimeError(f"expected output matching {pattern!r}")


def z3():
    require(run("z3", "-version"), r"^Z3 version 5\.4\.1\b")
    properties = []
    for file, pairs in [("qsid.smt2", 1), ("limits.smt2", 11), ("timeouts.smt2", 3)]:
        if run("z3", str(MODELS / file)).splitlines() != ["sat", "unsat"] * pairs:
            raise RuntimeError(f"{file}: expected satisfiable domains and unsatisfiable negations")
        properties.append({"file": file, "sat_unsat_pairs": pairs})
    return properties


def lean():
    binary = os.environ.get("LEAN", "lean")
    require(run(binary, "--version"), r"version 4\.36\.0,.*commit 611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9")
    theorems = {}
    for source in sorted(MODELS.glob("*.lean")):
        expected = re.findall(r"^theorem (\w+) ", source.read_text(), re.MULTILINE)
        if not expected:
            raise RuntimeError(f"{source.name}: no theorems")
        output = run(binary, "-DwarningAsError=true", str(source))
        audited = []
        for line in output.splitlines():
            match = re.fullmatch(r"'Masque\.(\w+)' (?:does not depend on any axioms|depends on axioms: \[([^\]]+)\])", line)
            if not match or (match[2] and not set(match[2].split(", ")) <= {"propext", "Classical.choice", "Quot.sound"}):
                raise RuntimeError(f"unexpected Lean axiom report: {line}")
            audited.append(match[1])
        theorems[source.name] = audited
        if sorted(expected) != sorted(audited):
            raise RuntimeError(f"{source.name}: missing or extra axiom audits")

    rust = run("cargo", "test", "--locked", "--manifest-path", "verification/rust/Cargo.toml",
               "--test", "lifecycle", "projected_edges", "--", "--nocapture").splitlines()
    nodes = {line[5:] for line in rust if line.startswith("node ")}
    actual = {line for line in rust if line.startswith("edge ")}
    model = run(binary, "--run", str(MODELS / "Lifecycle.lean")).splitlines()
    expected = {line for line in model if line.startswith("edge ")
                and " ".join(line.split()[1:6]) in nodes}
    if not actual or expected != actual:
        raise RuntimeError(f"Lean/BFS edges differ: {len(expected - actual)} missing, "
                           f"{len(actual - expected)} extra")
    print(f"  {len(nodes)} projections, {len(actual)} non-stuttering edges", flush=True)

    return {"audited_theorems": theorems, "projected_nodes": len(nodes), "projected_edges": len(actual)}


WIRE_KANI = ["-p", "masque-wire"]
CORE_KANI = ["--manifest-path", "verification/rust/Cargo.toml"]
KANI_GROUPS = {
    "wire": (WIRE_KANI, {
        "production_varint_roundtrip", "production_stream_association", "production_capsule_split",
        "production_forwarded_ip_frame", "production_ip_header_projection", "production_ip_extension_protocol",
        "production_icmp_error_embedded", "production_ip_control_limits", "production_uri_hex_digit",
        "production_dns_header_validation", "production_dns_query_and_answer_roundtrip", "production_dns_name_pointer_bounds",
        "production_dns_snapshot_completeness", "production_dns_cname_chain_bounds",
        "production_dns_soa_negative_ttl",
        "production_capsule_decoder_split_and_compaction",
        "production_capsule_decoder_rejects_oversize_header",
        "production_datagram_capsules_full_split",
        "production_internet_checksum_chunk_invariance", "production_icmp_ptb_plan_safety",
        "production_icmp_v6_error_and_redirect_suppression", "production_icmp_ptb_encode_never_panics",
        "production_icmp_ptb_encode_and_no_loop",
        "production_udp_bind_capsule_roundtrip_and_rejection",
        "production_udp_bind_datagram_codec_safety",
        "production_udp_bind_header_and_uri_validation",
    }),
    "retry": (WIRE_KANI, {"production_retry_envelope", "production_retry_fields", "production_retry_roundtrip"}),
    "policy": (CORE_KANI, {"ipv4_intervals", "ipv6_intervals", "ipv4_subtract_intervals", "ipv6_subtract_intervals",
                          "policy_mapped_v6_equivalence", "connect_ip_scope_narrowing", "reservation_and_release",
                          "ipv6_pool_cursor", "production_percent_triplet",
                          "dns_ip_strategy_partition", "dns_failover_rejects_truncated",
                          "dns_dual_stack_snapshot_completeness", "dns_udp_tcp_fallback_preserves_truncation",
                          "dns_permit_lifecycle", "account_protocol_and_revocation_monotonicity",
                          "dns_cache_ttl_clamping_and_zero_bypass",
                          "dns_cache_lru_bounds_and_expiry",
                          "dns_cache_lru_matches_reference_oracle",
                          "dns_cache_fast_path_and_dual_stack_consistency",
                          "account_revocation_epoch_monotonicity",
                          "account_port_and_cidr_narrowing",
                          "account_connect_ip_bidirectional_policy_monotonicity",
                          "account_tunnel_quota_accounting",
                          "account_shared_cap_consistency",
                          "connect_ip_mtu_and_ptb_limiter",
                          "connect_ip_ipv6_pmtud_state_machine",
                          "udp_bind_request_classification",
                          "udp_bind_family_selection_invariants",
                          "udp_bind_context_table_invariants"}),
    "batch": (CORE_KANI, {
        "batch_groups_cover_reported_prefix",
        "tun_batch_consumed_once",
        "udp_stage_retention",
        "h2_buf_tcp_write_conservation",
        "h2_udp_bind_batch_close_purge_and_capacity",
        "h2_flow_control_release_conservation",
    }),
    "timer": (CORE_KANI, {"timer_replace_earlier", "timer_replace_later", "timer_cancel_root", "timer_expire_due"}),
    "uring": (CORE_KANI, {
        "uring_user_data_roundtrip_and_disjoint",
        "uring_buf_ring_layout_and_indexing",
        "uring_send_pool_slot_conservation",
        "uring_target_recv_generation_and_lifecycle",
        "uring_teardown_retains_kernel_owned_storage",
    }),
}
KANI_COMPILER = r"rustc 1\.100\.0-nightly \(8925ea358 2026-08-20\)"


def kani_compiler():
    versions = run("cargo", "kani", "--version")
    require(versions, r"Kani Rust Verifier 0\.68\.0\b")
    require(versions, r"CBMC 6\.11\.0\b")
    bundle = Path(os.environ.get("KANI_HOME", Path.home() / ".kani")) / "kani-0.68.0"
    compiler = (bundle / "rustc-version").read_text().strip()
    require(compiler, KANI_COMPILER)
    print(f"Kani 0.68.0, CBMC 6.11.0, {compiler}, {platform.system()}/{platform.machine()}, timer map: two-key table, other harnesses: no Kani stubs", flush=True)
    return compiler


def check_kani_harnesses(harnesses, expected):
    if len(harnesses) != len(expected) or {name.split("::")[-1] for name in harnesses} != expected:
        raise RuntimeError("unexpected Kani harness set")


def kani_group(group):
    compiler = kani_compiler()
    manifest, expected = KANI_GROUPS[group]
    selection = [arg for name in sorted(expected) for arg in ("--harness", name)]
    output = run("cargo", "kani", *manifest, *selection, "--output-format", "terse", stream=True)
    count = len(expected)
    require(output, rf"{count} successfully verified harnesses, 0 failures, {count} total")
    harnesses = re.findall(r"^Checking harness ([^ ]+)\.\.\.$", output, re.MULTILINE)
    check_kani_harnesses(harnesses, expected)
    return {"compiler": compiler, "harnesses": harnesses}


def kani(reports=None):
    checked = []
    compilers = set()
    if reports is not None:
        revision = run("git", "rev-parse", "HEAD")
        names = {file.name for file in reports.glob("kani-*.json")}
        if names != {f"kani-{group}.json" for group in KANI_GROUPS}:
            raise RuntimeError("missing or unexpected Kani group reports")
    for group, (_, expected) in KANI_GROUPS.items():
        if reports is None:
            result = kani_group(group)
        else:
            report = json.loads((reports / f"kani-{group}.json").read_text())
            if (report["source"], report["passed"], report["system"], report["architecture"]) != (
                    revision, [group], "Linux", "x86_64"):
                raise RuntimeError(f"invalid Kani {group} report for this revision")
            result = report["results"][group]
            check_kani_harnesses(result["harnesses"], expected)
        require(result["compiler"], KANI_COMPILER)
        compilers.add(result["compiler"])
        checked.extend(result["harnesses"])
    if len(compilers) != 1:
        raise RuntimeError("inconsistent Kani compiler versions")
    return {"compiler": compilers.pop(), "harnesses": checked, "timer_positions": "two-key table",
            "syscall_contract": "per-batch success prefix or error, arbitrary valid fallback prefix"}


def tamarin():
    require(run("tamarin-prover", "--version"), r"tamarin-prover 1\.12\.0\b")
    require(run("maude", "--version"), r"^3\.5\.1$")
    protocol_models.check(MODELS / "Authorization.spthy", run, require)
    return {lemma: {"witness": witness, "relaxation": "falsified"}
            for lemma, (witness, _) in protocol_models.CASES.items()}


if __name__ == "__main__":
    checks = {"z3": z3, "lean": lean, "kani": kani, "tamarin": tamarin}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("check", choices=["all", *checks])
    parser.add_argument("--report", type=Path)
    parser.add_argument("--kani-group", choices=KANI_GROUPS)
    parser.add_argument("--kani-reports", type=Path)
    args = parser.parse_args()
    if args.kani_group:
        if args.check != "kani" or args.kani_reports:
            parser.error("--kani-group requires the kani check")
        checks = {args.kani_group: lambda: kani_group(args.kani_group)}
    if args.kani_reports:
        if args.check not in ("kani", "all"):
            parser.error("--kani-reports requires the kani or all check")
        checks["kani"] = lambda: kani(args.kani_reports)
    results = {}
    try:
        for name, check in checks.items():
            if args.kani_group or args.check in ("all", name):
                results[name] = check()
                print(f"{name}: passed", flush=True)
        if args.report:
            if run("git", "status", "--porcelain"):
                raise RuntimeError("release replay reports require a clean source revision")
            args.report.write_text(json.dumps({
                "source": run("git", "rev-parse", "HEAD"), "passed": list(results), "results": results,
                "tool_versions": {"z3": "5.4.1", "lean": "4.36.0", "kani": "0.68.0",
                                  "cbmc": "6.11.0", "tamarin": "1.12.0", "maude": "3.5.1"},
                "system": platform.system(), "architecture": platform.machine()
            }, indent=2) + "\n")
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        sys.exit(str(error))
