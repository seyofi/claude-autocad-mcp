"""G1A.2 mutation-sensitivity harness (evidence tool, NOT collected by the test suite, NOT product code).

For every mutant below it copies ``src/claude_cad_bridge`` to a private temporary directory, applies ONE textual defect to one module of the
copy and runs the CCB-IPC/3 protocol tests against that copy. A mutant is KILLED when at least one test fails. A surviving mutant would mean
that the test suite cannot see that defect; the run exits non-zero if any mutant survives or if the unmutated control does not pass.

    python docs/audit/g1a2_evidence/mutation_harness.py [--only M07,M12] [--out docs/audit/g1a2_evidence/mutation_results.txt]

The project tree is never modified; the temporary copies are deleted at the end. Run it with the project's virtual environment.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PKG = ROOT / "src" / "claude_cad_bridge"
TESTS = ["tests/test_protocol_conformance.py", "tests/test_protocol_properties.py", "tests/test_protocol_amendment.py", "tests/test_protocol_v3.py", "tests/test_protocol_v3_streams.py"]
BS = chr(92)  # a backslash, written this way so that this file contains no escape sequences in the strings below
NL = chr(10)

# (id, module, defect description, exact old text, new text)
MUTANTS: list[tuple[str, str, str, str, str]] = [
    ("M00", "messages.py", "SELF-CHECK: the protocol version token is changed (everything must fail, proving that the copy is the code under test)", "PROTOCOL_VERSION = 3", "PROTOCOL_VERSION = 4"),
    ("M01", "framing.py", "frame tag is never verified", "            if not hmac.compare_digest(frame_tag(self._key, self.rx_counter, payload), bytes(buf[HEADER_LEN + n : need])):", "            if False:"),
    ("M02", "framing.py", "tag does not cover the counter", 'struct.pack(">QI", counter, len(payload))', 'struct.pack(">QI", 0, len(payload))'),
    ("M03", "framing.py", "tag does not cover the length", 'struct.pack(">QI", counter, len(payload))', 'struct.pack(">QI", counter, 0)'),
    ("M04", "framing.py", "receive counter is not advanced", "            self.rx_counter += 1", "            self.rx_counter += 0"),
    ("M05", "framing.py", "receiver accepts counter OR counter + 1 (a window)", "            if not hmac.compare_digest(frame_tag(self._key, self.rx_counter, payload), bytes(buf[HEADER_LEN + n : need])):",
     "            if not (hmac.compare_digest(frame_tag(self._key, self.rx_counter, payload), bytes(buf[HEADER_LEN + n : need])) or hmac.compare_digest(frame_tag(self._key, self.rx_counter + 1, payload), bytes(buf[HEADER_LEN + n : need]))):"),  # fmt: skip
    ("M06", "framing.py", "JSON parser is called before the MAC is verified", "            self.mac_computations += 1", "            self.mac_computations += 1" + NL + "            self.parse_calls += 1"),
    ("M07", "framing.py", "magic is only checked once four bytes are present", "        k = min(len(buf), 4)", "        k = 4 if len(buf) >= 4 else 0"),
    ("M08", "framing.py", "a zero length is not refused from the header", "        if n == 0:", "        if n == -1:"),
    ("M09", "framing.py", "configured cap is not clamped to the hard ceiling", "        self._max = min(max_payload, HARD_MAX_PAYLOAD)" + NL + "        self._hs_max", "        self._max = max_payload" + NL + "        self._hs_max"),
    ("M10", "framing.py", "handshake cap is the hard ceiling instead of 4096", "HS_MAX_PAYLOAD = 4_096", "HS_MAX_PAYLOAD = 4_194_304"),
    ("M11", "framing.py", "the tagging latch can be set twice", '            raise RuntimeError("the frame-tagging latch is one-way and can be set once")', "            pass"),
    ("M12", "framing.py", "frame timeout is never reported by check_timeout", "        if self._error is None and self._started is not None and self._buf and self._clock() - self._started >= self._timeout:",
     "        if False:"),
    ("M13", "framing.py", "bytes that arrive after the frame deadline are accepted", "        elif self._buf and self._clock() - self._started >= self._timeout:", "        elif False:"),
    ("M14", "framing.py", "tag compared with == instead of a constant-time primitive", "if not hmac.compare_digest(frame_tag(self._key, self.rx_counter, payload), bytes(buf[HEADER_LEN + n : need])):",
     "if frame_tag(self._key, self.rx_counter, payload) != bytes(buf[HEADER_LEN + n : need]):"),
    ("M15", "framing.py", "the CCB3-FRAME label is not part of the tag", "hmac.new(key, LABEL_FRAME + struct.pack(", "hmac.new(key, struct.pack("),
    ("M16", "handshake.py", "both directions use the same key", "    k_s2c = hmac.new(secret, LABEL_KEY_S2C + b" + chr(34) + BS + "x01" + chr(34) + ", hashlib.sha256).digest()", "    k_s2c = k_c2s"),
    ("M17", "handshake.py", "label reuse: the client proof uses the connector label", "LABEL_C = b" + chr(34) + "CCB3-C" + BS + "x00" + chr(34), "LABEL_C = LABEL_S"),
    ("M18", "handshake.py", "the key sanity filter accepts constant keys", "    return type(raw) is bytes and len(raw) == KEY_LEN and len(set(raw)) > 1", "    return type(raw) is bytes and len(raw) == KEY_LEN"),
    ("M19", "handshake.py", "session secret ignores proof_c", "LABEL_SESSION + transcript + proof_s_bytes + proof_c_bytes", "LABEL_SESSION + transcript + proof_s_bytes"),
    ("M20", "session.py", "a fatal error is still answered with an error frame", "        if err.fatal:" + NL + "            return self._fatal(err.code)",
     "        if err.fatal:" + NL + "            reply = self._error(err.code, safe_id(message), safe_seq(message), err.retry_after_ms)" + NL + "            self._fatal(err.code)" + NL + "            return reply"),
    ("M21", "session.py", "handshake messages are accepted after the latch", "        if type(kind) is str and kind in HANDSHAKE_TYPES:", "        if False:"),
    ("M22", "session.py", "the reserved counter is not enforced on receive", "        if counter == self._cfg.counter_last and not fin:", "        if False:"),
    ("M23", "session.py", "the sender never switches to shutdown(limit)", '        if self.tx_counter >= self._cfg.counter_last and message.get("type") != "shutdown":', "        if False:"),
    ("M24", "session.py", "the send counter is not consumed", "        self.tx_counter += 1" + NL + "        return frame", "        return frame"),
    ("M25", "session.py", "bytes buffered behind a FIN are not judged", "        if self._decoder.buffered:" + NL + "            return self._fatal(", "        if False:" + NL + "            return self._fatal("),
    ("M26", "session.py", "bytes after a received FIN are accepted", '        if self.state == "READY" and self.rx_state == "FIN_RECEIVED" and data:', "        if False:"),
    ("M27", "session.py", "a request that arrives after our own FIN is executed", '        if self.tx_state != "OPEN":  # after our FIN nothing is answered and nothing is executed (S-9, O-4)', "        if False:"),
    ("M28", "session.py", "no answer is sent before the FIN at a local shutdown (O-1)", '                out += self._abort_with("E_SHUTDOWN")', "                self._abort_task()"),
    ("M29", "session.py", "the client's FIN does not cancel the request in flight (O-2)", '            out += self._abort_with("E_CANCELLED")  # O-2:', "            pass  # O-2:"),
    ("M30", "session.py", "the shutdown grace timer never expires", "        if self._grace_started is not None and now - self._grace_started >= self._cfg.grace_s:", "        if False:"),
    ("M31", "session.py", "K is used directly as the frame key of the received direction", "        self._decoder.activate(k_c2s)  # frames we RECEIVE", "        self._decoder.activate(self._cfg.key)  # frames we RECEIVE"),
    ("M32", "session.py", "the connector receives with the wrong direction key", "        self._decoder.activate(k_c2s)  # frames we RECEIVE", "        self._decoder.activate(k_s2c)  # frames we RECEIVE"),
    ("M33", "client.py", "the client does not verify ok_proof", '            if not proofs_equal(expected_ok, message["ok_proof"]):', "            if False:"),
    ("M34", "client.py", "the client does not verify proof_s", '        if not proofs_equal(expected, message["proof_s"]):', "        if False:"),
    ("M35", "client.py", "a request outcome can be overwritten", "            if current is None:" + NL + "                self.outcomes[rid] = outcome", "            if True:" + NL + "                self.outcomes[rid] = outcome"),
    ("M36", "client.py", "the client never answers the connector's FIN", '        if self.tx_state == "OPEN" and self._auto_reply:', "        if False:"),
    ("M37", "messages.py", "upper-case hexadecimal is accepted in UUID text", '_UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")',
     '_UUID4 = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}")'),
    ("M41", "messages.py", "the UUID version nibble is not enforced", '-4[0-9a-f]{3}-[89ab]', '-[0-9a-f]{4}-[89ab]'),
    ("M42", "messages.py", "the UUID variant nibble is not enforced", '-[89ab][0-9a-f]{3}-', '-[0-9a-f]{4}-'),
    ("M38", "messages.py", "a client may send reason disabled", 'one_of("exit", "fault", "limit")', 'one_of("disabled", "exit", "fault", "limit")'),
    ("M39", "canonical.py", "floats are accepted by the decoder", '    raise ProtocolError("E_BAD_JSON")' + NL + NL + NL + "def _pairs(", "    return float(_text)" + NL + NL + NL + "def _pairs("),
    ("M40", "canonical.py", "a non-object top level is a non-fatal schema error", '        raise ProtocolError("E_BAD_JSON")  # N-7 step 5', '        raise ProtocolError("E_SCHEMA")  # N-7 step 5'),
]


def run_tests(src: Path) -> tuple[int, str]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    cmd = [sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", "--override-ini", f"pythonpath={src.as_posix()}", *TESTS]
    result = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
    tail = (result.stdout.strip().splitlines() or [""])[-1]
    return result.returncode, tail


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", default="")
    parser.add_argument("--out", default="")
    args = parser.parse_args()
    only = {x for x in args.only.split(",") if x}
    lines: list[str] = []
    survivors: list[str] = []
    started = time.time()
    with tempfile.TemporaryDirectory(prefix="g1a2_mut_") as tmp:
        base = Path(tmp)
        control = base / "control" / "src"
        shutil.copytree(PKG, control / "claude_cad_bridge", ignore=shutil.ignore_patterns("__pycache__"))
        code, tail = run_tests(control)
        lines.append(f"CONTROL (unmutated copy): {'PASS' if code == 0 else 'FAIL'} - {tail}")
        if code != 0:
            print("\n".join(lines))
            return 2
        for ident, module, text, old, new in MUTANTS:
            if only and ident not in only:
                continue
            work = base / ident / "src"
            shutil.copytree(PKG, work / "claude_cad_bridge", ignore=shutil.ignore_patterns("__pycache__"))
            target = work / "claude_cad_bridge" / "ipc_protocol" / module
            body = target.read_text(encoding="utf-8")
            if body.count(old) != 1:
                lines.append(f"{ident} {module}: PATTERN NOT FOUND EXACTLY ONCE ({body.count(old)}) - {text}")
                survivors.append(ident)
                continue
            target.write_text(body.replace(old, new), encoding="utf-8", newline="")
            code, tail = run_tests(work)
            verdict = "KILLED" if code != 0 else "SURVIVED"
            if ident == "M00" and code == 0:
                lines.append("M00 SURVIVED: the tests did not run against the mutated copy; the harness is invalid")
                print(NL.join(lines))
                return 3
            if code == 0:
                survivors.append(ident)
            lines.append(f"{ident} {module:13} {verdict:8} {text}  [{tail}]")
            shutil.rmtree(base / ident, ignore_errors=True)
    lines.append(f"{len([m for m in MUTANTS if not only or m[0] in only]) - len(survivors)} killed, {len(survivors)} survived or invalid ({time.time() - started:.0f} s)")
    output = "\n".join(lines)
    print(output)
    if args.out:
        Path(args.out).write_text(output + "\n", encoding="utf-8")
    return 1 if survivors else 0


if __name__ == "__main__":
    raise SystemExit(main())
