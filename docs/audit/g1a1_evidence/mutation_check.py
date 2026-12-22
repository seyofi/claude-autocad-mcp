"""G1A.1 mutation-sensitivity harness (NT-26). Design/test evidence only - NOT part of the product and not collected by the test suite.

Injects ONE defect at a time into a TEMPORARY COPY of src/claude_cad_bridge and runs the protocol tests against that copy
(pytest's `pythonpath` is overridden so the copy is the one imported). The project tree is never modified.
Usage (from anywhere):  <venv python> docs/audit/g1a1_evidence/mutation_check.py [--no-vectors] [mutant-id-prefix ...]
Results are printed; a mutant is KILLED when at least one test fails.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

PROJECT = pathlib.Path(__file__).resolve().parents[3]
PKG = PROJECT / "src" / "claude_cad_bridge"
S, C, F, H, A, M, CL = (f"ipc_protocol/{n}.py" for n in ("session", "canonical", "framing", "handshake", "audit", "messages", "client"))
TESTS = ["tests/test_protocol_conformance.py", "tests/test_protocol_properties.py", "tests/test_protocol_amendment.py"]
MUTANTS = [
    # --- the amendment itself (what NT-26 requires) ---
    ("N01 transcript omits the hello", H, "h = canonical_bytes(hello)", "h = canonical_bytes({})"),
    ("N02 transcript omits hello_ack.limits", H, 'if key != "proof_s"}', 'if key not in ("proof_s", "limits")}'),
    ("N03 transcript omits hello_ack.max_class", H, 'if key != "proof_s"}', 'if key not in ("proof_s", "max_class")}'),
    ("N04 transcript omits the length prefixes", H, "LABEL_TRANSCRIPT + _u32(len(h)) + h + _u32(len(a)) + a", "LABEL_TRANSCRIPT + h + a"),
    ("N05 proof_s omits the transcript", H, "LABEL_S + transcript + _u32(pid_connector)", "LABEL_S + _u32(pid_connector)"),
    ("N06 proof_c omits proof_s", H, "LABEL_C + transcript + proof_s_bytes + _u32(pid_client)", "LABEL_C + transcript + _u32(pid_client)"),
    ("N07 proof_c uses the connector label", H, 'LABEL_C = b"CCB2-C\\x00"', 'LABEL_C = b"CCB2-S\\x00"'),
    ("N08 pid order not swapped in proof_c", H, "_u32(pid_client) + _u32(pid_connector), hashlib.sha256).digest()\n\n\ndef ok_proof", "_u32(pid_connector) + _u32(pid_client), hashlib.sha256).digest()\n\n\ndef ok_proof"),
    ("N09 ok_proof omits the transcript", H, "LABEL_OK + transcript + proof_s_bytes", "LABEL_OK + proof_s_bytes"),
    ("N10 version 1 not withdrawn", H, "SUPPORTED_VERSIONS = (2,)", "SUPPORTED_VERSIONS = (1, 2)"),
    ("N11 plain == for the proof comparison", H, "    return hmac.compare_digest(expected, received)\n\n\ndef select_version", "    return expected == received\n\n\ndef select_version"),
    ("N12 connector ignores the hello in the transcript", S, "self._transcript = transcript_hash(message, ack)", "self._transcript = transcript_hash({}, ack)"),
    ("N13 connector never checks proof_c", S, "if not (proof_ok and session_ok):", "if False:"),
    ("N14 connector sends a constant ok_proof", S, 'b64u_encode(confirmation)', 'b64u_encode(bytes(32))'),
    ("N15 client hashes an empty hello", CL, "transcript_hash(self._hello_obj, message)", "transcript_hash({}, message)"),
    ("N16 client skips the proof_s check", CL, 'if not proofs_equal(expected, message["proof_s"]):', "if False:"),
    ("N17 client skips the ok_proof check", CL, 'if not proofs_equal(expected_ok, message["ok_proof"]):', "if False:"),
    ("N18 client accepts a version it did not offer", CL, 'or message["v"] not in self._offered:', ":"),
    ("N19 ok_proof optional in the schema", M, '"ok_proof": (b64(32), True)', '"ok_proof": (b64(32), False)'),
    ("N20 magic back to CCB1", F, 'MAGIC = b"CCB2"', 'MAGIC = b"CCB1"'),
    # --- earlier G1A mutants that still apply ---
    ("M01 replay check removed", S, "if mid in self._ids:", "if False:"),
    ("M02 class ceiling removed", S, "elif CLASS_RANK[tool.klass] > CLASS_RANK[self._cfg.max_class]:", "elif False:"),
    ("M05 oversize header accepted", F, "if length > self._max:", "if False:"),
    ("M06 frame timeout off by one", F, "self._clock() - self._started >= self._timeout", "self._clock() - self._started > self._timeout"),
    ("M07 duplicate keys allowed", C, "if key in out or not KEY_RE.fullmatch(key):", "if not KEY_RE.fullmatch(key):"),
    ("M08 NaN/Infinity accepted", C, "parse_constant=_reject_constant, ", ""),
    ("M09 sequence check removed", S, "if seq != self._in_seq + 1:", "if False:"),
    ("M10 audit hash ignores the previous hash", A, 'return hashlib.sha256(prev.encode("ascii") + canonical_bytes(body)).hexdigest()', "return hashlib.sha256(canonical_bytes(body)).hexdigest()"),
    ("M11 verifier skips hash recomputation", A, 'or record["hash"] != _hash(prev, record):', ":"),
    ("M12 audit sink failure swallowed", A, 'raise ProtocolError("E_AUDIT_UNAVAILABLE") from None', "pass"),
    ("M13 bool accepted as integer", M, "if type(value) is not int or not lo <= value <= hi:  # bool is NOT accepted", "if not isinstance(value, int) or not lo <= value <= hi:"),
    ("M15 claimed pid not compared with the peer", S, "if claimed_pid != self.peer.pid:", "if False:"),
    ("M17 client accepts any max_class", CL, 'if message["max_class"] != "READ" or set(message["caps"]) - set(CAPS):', 'if set(message["caps"]) - set(CAPS):'),
    ("M18 connector accepts a reused client nonce", S, "if nonce in self._nonces:", "if False:"),
    ("M19 auth throttle disabled", H, "if now < self._locked_until:", "if False:"),
    ("M20 class mismatch check removed", S, 'elif message["class"] != tool.klass:', "elif False:"),
    ("M21 depth limit 16 -> 64", C, "MAX_DEPTH = 16", "MAX_DEPTH = 64"),
    ("M22 response size cap ignored", S, "return encode_frame(message, self._cfg.max_frame)", "return encode_frame(message, 4_194_304)"),
    ("M23 heartbeat loss never closes", S, "if now - self._last_in > HEARTBEAT_S * HEARTBEAT_MISSES:", "if False:"),
    ("M24 request deadline ignored", S, 'if self._cfg.clock() > pending["deadline"]:', "if False:"),
    ("M25 cancel ignored", S, 'if pending["cancel"]:', "if False:"),
    ("M26 unvalidated id echoed in errors", M, "return value if type(value) is str and _UUID4.fullmatch(value) else None", "return value if type(value) is str else None"),
]


def main() -> None:
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    no_vectors = '--no-vectors' in sys.argv  # deselect the exact-vector tests to show which mutants the NT/behaviour tests kill ON THEIR OWN
    only = args
    results = []
    for name, rel, old, new in MUTANTS:
        if only and not any(name.startswith(o) for o in only):
            continue
        work = pathlib.Path(tempfile.mkdtemp(prefix="g1a1_mut_"))
        try:
            shutil.copytree(PKG, work / "claude_cad_bridge", ignore=shutil.ignore_patterns("__pycache__"))
            target = work / "claude_cad_bridge" / rel
            text = target.read_text(encoding="utf-8")
            if text.count(old) != 1:
                results.append((name, "PATTERN-NOT-FOUND", ""))
                continue
            target.write_text(text.replace(old, new), encoding="utf-8")
            env = {**os.environ, "PYTHONPATH": str(work), "PYTHONDONTWRITEBYTECODE": "1"}  # full environment (a stripped one makes Windows create stray folders)
            proc = subprocess.run([sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", "-o", f"pythonpath={work}", *TESTS,
                                  *(["--deselect", "tests/test_protocol_conformance.py::test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end",
                                     "--deselect", "tests/test_protocol_conformance.py::test_pt01_tv01_ping_frame_and_pong_echo"] if no_vectors else [])],
                                  cwd=str(PROJECT), env=env, capture_output=True, text=True, timeout=300)
            first = next((ln for ln in proc.stdout.splitlines() if ln.startswith("FAILED")), "")
            results.append((name, "KILLED" if proc.returncode != 0 else "SURVIVED", first[:100]))
        finally:
            shutil.rmtree(work, ignore_errors=True)
    for r in results:
        print(" | ".join(r))
    print("killed:", sum(1 for r in results if r[1] == "KILLED"), "survived:", sum(1 for r in results if r[1] == "SURVIVED"),
          "pattern problems:", sum(1 for r in results if r[1] == "PATTERN-NOT-FOUND"), "total:", len(results))


main()
