"""Compare the production native-DATAGRAM decision with Lean's finite table."""
from pathlib import Path
import hashlib
import json

from protocol_models import CASES
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RUST = ROOT / "src/connection/datagram_input.rs"
LEAN = ROOT / "verification/models/Lifecycle.lean"

def constructors(source, name):
    block = source.split(f"inductive {name} where\n", 1)[1].split("\nderiving", 1)[0]
    if not re.fullmatch(r"(\s*\| [A-Za-z]+)+", block):
        raise ValueError(f"unsupported {name} constructors")
    return re.findall(r"\| ([A-Za-z]+)", block)

def lean_rows(source):
    states = constructors(source, "Association")
    outputs = constructors(source, "Input")
    body = source.split("def native : Association → Bool → Input\n", 1)[1].split("\n\n", 1)[0]
    rows = {}
    for line in body.splitlines():
        patterns, result = line.strip().split(" => .")
        if result not in outputs:
            raise ValueError("unknown model decision")
        for pattern in patterns.split("|")[1:]:
            state, unread = pattern.strip().removeprefix(".").split(", ")
            if state not in states or unread not in {"true", "false", "_"}:
                raise ValueError("unknown model pattern")
            for flag in (["false", "true"] if unread == "_" else [unread]):
                if (state,flag) in rows:
                    raise ValueError("overlapping model patterns")
                rows[state,flag] = result
    if len(rows) != 2 * len(states):
        raise ValueError("nonexhaustive model")
    return states, outputs, rows

def rust_rows(source, states, outputs):
    # Generate exhaustive Rust matches. Adding a production variant breaks
    # compilation until the Lean mapping is reviewed.
    def variant(name):
        return name[0].upper() + name[1:]
    arms = ",".join(f'Input::{variant(v)} => "{v}"' for v in outputs)
    names = ",".join(f'Association::{variant(v)} => "{v}"' for v in states)
    values = ",".join(f"Association::{variant(v)}" for v in states)
    driver = f'''
mod datagram_input;
use datagram_input::{{Association, Input}};
fn main() {{
    for s in [{values}] {{
        let name = match s {{ {names} }};
        for flag in [false,true] {{
            let action = match s.native(flag) {{ {arms} }};
            println!("{{name}} {{flag}} {{action}}");
        }}
    }}
}}
'''
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory)
        (path / "datagram_input.rs").write_text(source)
        (path / "main.rs").write_text(driver)
        subprocess.run(["rustc", "--edition=2024", "-Dwarnings", "main.rs"], cwd=path, check=True)
        lines = subprocess.check_output([path / "main"], text=True).splitlines()
    return {(s,f):a for s,f,a in (line.split() for line in lines)}

# Textual anchors deliberately gate review of changes at the trust boundary.
# Executable correspondence for the finite native table is checked above.
GUARDS = {
    "binding": ("src/server/shard_packets.rs", "handle_packet", "let Some(odcid) = self.shared.retry_tokens.validate(from, local, token)",
                "!Issued(source,listener,cid), Slot(listener,cid)"),
    "unique_live_slot": ("src/server/shard_packets.rs", "handle_packet", "let std::collections::hash_map::Entry::Vacant(entry) = routes.entry(scid)",
                         "Slot(listener,cid) ]"),
    "observed_before_release": ("src/server/shard_lifecycle.rs", "enforce_roster", "!current.still_authorizes(identity)",
                                "Stopped(conn,fresh) ] --[ Released(conn,fresh)"),
    "tls_epoch": ("src/server/tls.rs", "install", "boring_sys::SSL_set_session_id_context(ssl.as_ptr(), session_context.as_ptr(), session_context.len(),)", "!Ticket(original,ctx), Fr(~conn)"),
    "no_early_dispatch": ("src/server/shard_packets.rs", "handle_packet", "client.h3.is_none() && client.quic.is_established() && !client.quic.is_in_early_data()",
                          "Session(conn,'complete') ] --[ Dispatch"),
    "active_retry": ("src/server/tls/ech.rs", "install", "std::iter::once((&self.active, 1)).chain(self.previous.iter().map(|bundle| (bundle, 0)))",
                     "!ActiveEch(ctx,key) ] --[ RetryConfig"),
    "no_resurrection_after_restore": ("src/auth.rs", "rebind_epochs", "next_revocation_epoch(prev.map(BasicAccount::revocation_epoch), prev.is_some_and(|prev| prev.policy.enabled), incoming.policy.enabled, unchanged, reload_epoch,)",
                                      "Fr(~new_ep) ] --[ AccountRestored(acct,old_ep,~new_ep)"),
    "retry_net_binding": ("src/server/retry.rs", "validate_at", "retry::validated_cid(body, source, local, now, self.ttl.as_secs())",
                          "In(senc(<source,listener,cid>,k))"),
    "dns_cache_preserves_caller_policy": ("src/tunnel/target.rs", "from_snapshot", "!unique.iter().all(|address| { !address.ip().to_canonical().is_unspecified() && policy.is_allowed(address.ip()) })",
                                          "!CallerPolicy(caller,ip)"),
}


def check_guards():
    if set(GUARDS) != set(CASES):
        raise ValueError("Tamarin guard manifest and mutation suite differ")
    model = (ROOT / "verification/models/Authorization.spthy").read_text()
    scanner = ["cargo", "run", "--quiet", "--locked", "--manifest-path",
               "verification/inventory/Cargo.toml", "--", "anchor"]
    for lemma, (path, method, rust_guard, premise) in GUARDS.items():
        def count(file):
            return int(subprocess.check_output([*scanner, file, method, rust_guard], cwd=ROOT))
        if count(path) != 1 or premise not in model or f"lemma {lemma}:" not in model:
            raise ValueError(f"review scoped production and symbolic guards for {lemma}")
        if lemma == "active_retry":
            # Leave the identical iterator in fingerprint() intact.
            from tempfile import TemporaryDirectory
            source = (ROOT / path).read_text()
            before, install = source.split("fn install(", 1)
            mutated = install.replace(rust_guard, "std::iter::empty()", 1)
            with TemporaryDirectory() as scratch:
                copy = Path(scratch) / "ech.rs"
                copy.write_text(before + "fn install(" + mutated)
                if count(copy):
                    raise ValueError("ECH install mutation escaped the scoped guard check")


def lifecycle_fingerprint():
    from_model = LEAN.read_text().split("def step ", 1)[1].split("def Safe", 1)[0]
    output = subprocess.check_output(
        ["cargo", "test", "--locked", "--manifest-path", "verification/rust/Cargo.toml",
         "--test", "lifecycle", "projected_edges", "--", "--nocapture"],
        cwd=ROOT, text=True, stderr=subprocess.PIPE,
    )
    edges = sorted(line for line in output.splitlines() if line.startswith(("edge ", "node ")))
    if not edges:
        raise ValueError("missing Rust BFS trace")
    def digest(text):
        return hashlib.sha256(text.encode()).hexdigest()
    return {"lean_step": digest(from_model), "rust_projection": digest("\n".join(edges))}


def main():
    check_guards()
    if lifecycle_fingerprint() != json.loads((ROOT / "verification/lifecycle-fingerprint.json").read_text()):
        raise ValueError("lifecycle drift: replay Lean correspondence and review both fingerprints")
    lean = LEAN.read_text()
    rust = RUST.read_text()
    states, outputs, expected = lean_rows(lean)
    actual = rust_rows(rust, states, outputs)
    if expected != actual:
        raise ValueError("Rust/Lean native DATAGRAM decisions differ")
    # A change to either side independently must be visible to the comparison.
    changed = lean.replace(".ordinary, _ => .abortRequest", ".ordinary, _ => .drop")
    if lean_rows(changed)[2] == actual:
        raise ValueError("Lean drift self-test failed")
    changed = rust.replace("Self::Ordinary => Input::AbortRequest", "Self::Ordinary => Input::Drop")
    # Keep the removed outcome constructible so rustc's dead_code lint is
    # independent of the semantic mismatch being tested.
    changed = "#![allow(dead_code)]\n" + changed
    if rust_rows(changed, states, outputs) == expected:
        raise ValueError("Rust drift self-test failed")
    print(f"{len(actual)} production/Lean decisions agree, both drift checks detected")

if __name__ == "__main__":
    main()
