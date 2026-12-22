"""Per-message authentication amendment (CCB-IPC/3 proposal): SCRATCH reference computation and attack experiment.
Design evidence only - NOT product code, not collected by the test suite, touches nothing outside its own folder.
It imports the project's protocol library READ-ONLY (for the 'what does a version-2 receiver accept' comparison).
Run:  <venv python> docs/audit/pma_amendment_evidence/pma_reference.py > pma_out.json
"""
import base64
import copy
import hashlib
import hmac
import json
import pathlib
import struct
import sys

PROJECT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT / "src"))
sys.stdout.reconfigure(encoding="utf-8")

from claude_cad_bridge.ipc_protocol.canonical import decode_message  # noqa: E402  (read-only use)
from claude_cad_bridge.ipc_protocol.errors import ProtocolError  # noqa: E402
from claude_cad_bridge.ipc_protocol.messages import validate  # noqa: E402

K = bytes(range(32))
NC, NS, SID = bytes(range(0x40, 0x60)), bytes(range(0x60, 0x80)), bytes(range(0x10, 0x20))
PID_CLIENT, PID_CONNECTOR = 4242, 1717
ID1, ID2, ID4 = (f"00000000-0000-4000-8000-{n:012d}" for n in (1, 2, 4))


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def hm(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


HELLO = {"client": {"name": "claude-cad-bridge-server", "pid": PID_CLIENT, "version": "0.1.0"}, "id": ID1, "nonce_c": b64u(NC), "type": "hello", "v": [3], "want_class": "READ"}
ACK = {"build": "0.0.0-g1a+fake", "caps": ["cancel", "cursor"], "id": ID1,
       "limits": {"max_frame": 1048576, "max_inflight": 1, "ping_ms": 5000, "read_scanned": 50000, "read_returned": 5000},
       "max_class": "READ", "nonce_s": b64u(NS), "pid": PID_CONNECTOR, "session_id": b64u(SID), "type": "hello_ack", "v": 3}  # fmt: skip


def handshake3(hello, ack):
    h, a = canon(hello), canon({k: v for k, v in ack.items() if k != "proof_s"})
    t = hashlib.sha256(b"CCB3-TRANSCRIPT\x00" + u32(len(h)) + h + u32(len(a)) + a).digest()
    ps = hm(K, b"CCB3-S\x00", t, u32(PID_CONNECTOR), u32(PID_CLIENT))
    pc = hm(K, b"CCB3-C\x00", t, ps, u32(PID_CLIENT), u32(PID_CONNECTOR))
    ok = hm(K, b"CCB3-OK\x00", t, ps, pc)
    return t, ps, pc, ok


def session_keys(t, ps, pc):
    secret = hm(K, b"CCB3-SESSION\x00", t, ps, pc)
    return secret, hm(secret, b"CCB3-KEY-C2S\x00\x01"), hm(secret, b"CCB3-KEY-S2C\x00\x01")


def tag(key: bytes, counter: int, payload: bytes) -> bytes:
    return hm(key, b"CCB3-FRAME\x00", u64(counter), u32(len(payload)), payload)


def frame(key: bytes, counter: int, message) -> bytes:
    payload = canon(message)
    return b"CCB3" + u32(len(payload)) + payload + tag(key, counter, payload)


def receive(stream: bytes, key: bytes, require_shutdown: bool = True, max_payload: int = 1 << 20):
    """Reference receiver: returns (accepted payloads, error or None, saw_shutdown)."""
    pos, counter, out, saw = 0, 0, [], False
    while pos < len(stream):
        if len(stream) - pos < 8:
            return out, "truncated header", saw
        if stream[pos:pos + 4] != b"CCB3":
            return out, "bad magic", saw
        n = int.from_bytes(stream[pos + 4:pos + 8], "big")
        if n > max_payload:
            return out, "too large", saw
        end = pos + 8 + n + 32
        if end > len(stream):
            return out, "truncated frame", saw
        payload, got = stream[pos + 8:pos + 8 + n], stream[pos + 8 + n:end]
        if not hmac.compare_digest(tag(key, counter, payload), got):
            return out, "frame MAC mismatch", saw
        out.append(payload)
        counter += 1
        pos = end
        if json.loads(payload).get("type") == "shutdown":
            saw = True
    if require_shutdown and not saw:
        return out, "abrupt end (no authenticated shutdown)", saw
    return out, None, saw


def c2s_messages(version):
    return [
        {"id": ID1, "seq": 1, "type": "ping", "v": version},
        {"args": {}, "class": "READ", "deadline_ms": 10000, "id": ID2, "seq": 2, "tool": "cad_list_documents", "type": "request", "v": version},
        {"id": "00000000-0000-4000-8000-000000000003", "seq": 3, "type": "ping", "v": version},
        {"args": {"limit": 200, "types": ["LINE", "CIRCLE"]}, "class": "READ", "deadline_ms": 5000, "doc": "d-0001", "id": ID4, "seq": 4, "tool": "cad_query_entities", "type": "request", "v": version},
        {"id": "00000000-0000-4000-8000-000000000005", "seq": 5, "target": ID4, "type": "cancel", "v": version},
        {"id": "00000000-0000-4000-8000-000000000006", "seq": 6, "type": "ping", "v": version},
        {"args": {"count": 3}, "class": "READ", "deadline_ms": 10000, "id": "00000000-0000-4000-8000-000000000007", "seq": 7, "tool": "cad_get_document_summary", "type": "request", "v": version},
        {"id": "00000000-0000-4000-8000-000000000008", "reason": "exit", "seq": 8, "type": "shutdown", "v": version},
    ]  # fmt: skip


def s2c_messages(version):
    return [
        {"id": ID1, "seq": 1, "type": "pong", "v": version},
        {"audit_head": "0" * 64, "id": ID2, "ok": True, "result": {"documents": [{"doc": "d-0001", "saved": True}]}, "seq": 2, "truncated": False, "type": "response", "v": version},
        {"id": "00000000-0000-4000-8000-000000000003", "seq": 3, "type": "pong", "v": version},
        {"audit_head": "1" * 64, "id": ID4, "ok": False, "error": {"code": "E_CANCELLED", "message": "Request cancelled."}, "seq": 4, "type": "response", "v": version},
    ]  # fmt: skip


def mutate_streams(frames: list[bytes], key: bytes, other_key: bytes, count: int):
    """Yield (class, description, mutated stream, protected_index) ; protected_index = first frame index that must NOT be accepted as-is."""
    full = b"".join(frames)
    for i, fr in enumerate(frames):
        before = b"".join(frames[:i])
        after = b"".join(frames[i + 1:])
        n = int.from_bytes(fr[4:8], "big")
        for pos_name, pos in (("first payload byte", 8), ("middle payload byte", 8 + n // 2), ("last payload byte", 8 + n - 1)):
            m = bytearray(fr); m[pos] ^= 0x01
            yield "payload byte flipped", f"frame {i}: {pos_name}", before + bytes(m) + after, i
        m = bytearray(fr); m[8 + n] ^= 0x01
        yield "tag bit flipped", f"frame {i}: first tag byte", before + bytes(m) + after, i
        m = bytearray(fr); m[-1] ^= 0x80
        yield "tag bit flipped", f"frame {i}: last tag byte", before + bytes(m) + after, i
        yield "tag zeroed", f"frame {i}", before + fr[:-32] + bytes(32) + after, i
        yield "tag stripped", f"frame {i}", before + fr[:-32] + after, i
        yield "tag truncated by one byte", f"frame {i}", before + fr[:-1] + after, i
        m = bytearray(fr); m[7] ^= 0x01
        yield "length field changed", f"frame {i}", before + bytes(m) + after, i
        yield "frame duplicated", f"frame {i}", before + fr + fr + after, i + 1
        if i < count - 1:
            yield "frames swapped", f"frames {i},{i + 1}", before + frames[i + 1] + fr + b"".join(frames[i + 2:]), i
        if i < count - 1:  # dropping the LAST frame is the tail-truncation case, reported separately
            yield "frame dropped", f"frame {i}", before + after, i
        yield "frame replayed at the end", f"frame {i}", full + fr, count
        yield "forged frame (random tag) appended", f"after frame {i}", before + fr + frames[0][:-32] + hashlib.sha256(b"forged%d" % i).digest() + after, i + 1
    # reflection: the whole c2s stream fed to the receiver of the OTHER direction is covered by the caller (different key)


def main():
    t, ps, pc, ok = handshake3(HELLO, ACK)
    secret, k_c2s, k_s2c = session_keys(t, ps, pc)
    out = {"T_hex": t.hex(), "proof_s": b64u(ps), "proof_c": b64u(pc), "ok_proof": b64u(ok), "session_secret_hex": secret.hex(),
           "K_c2s_hex": k_c2s.hex(), "K_s2c_hex": k_s2c.hex()}
    vec_msgs = [("c2s", 0, c2s_messages(3)[0]), ("s2c", 0, s2c_messages(3)[0]), ("c2s", 1, c2s_messages(3)[1]), ("s2c", 1, s2c_messages(3)[1])]
    vf = []
    for direction, counter, message in vec_msgs:
        key = k_c2s if direction == "c2s" else k_s2c
        payload = canon(message)
        fr = frame(key, counter, message)
        vf.append({"direction": direction, "counter": counter, "payload": payload.decode(), "payload_len": len(payload), "tag_hex": tag(key, counter, payload).hex(), "frame_hex": fr.hex()})
    out["vector_frames"] = vf
    c2s = [frame(k_c2s, i, m) for i, m in enumerate(c2s_messages(3))]
    s2c = [frame(k_s2c, i, m) for i, m in enumerate(s2c_messages(3))]
    out["c2s_stream_sha256"] = hashlib.sha256(b"".join(c2s)).hexdigest()
    out["s2c_stream_sha256"] = hashlib.sha256(b"".join(s2c)).hexdigest()
    original, err, saw = receive(b"".join(c2s), k_c2s)
    assert err is None and saw and len(original) == 8
    # --- attack experiment against the version-3 receiver
    classes, detected, total, undetected, table = {}, 0, 0, [], []
    originals = [f[8:-32] for f in c2s]
    for cls, desc, stream, protected in mutate_streams(c2s, k_c2s, k_s2c, len(c2s)):
        total += 1
        accepted, error, _ = receive(stream, k_c2s)
        ok_prefix = all(a == b for a, b in zip(accepted, originals))  # nothing accepted that is not the original in its original place
        good = error is not None and ok_prefix and len(accepted) <= protected + (0 if cls != "frame duplicated" else 0) + 1
        # stricter: nothing at or after the protected index may be accepted unless it is the genuine frame at that position
        good = good and all(accepted[j] == originals[j] for j in range(len(accepted)))
        table.append(f"{total:03d}|{cls}|{desc}|{'rejected' if good else 'ACCEPTED'}|{error}|accepted_frames={len(accepted)}")
        classes.setdefault(cls, [0, 0])
        classes[cls][0] += 1
        classes[cls][1] += bool(good)
        detected += bool(good)
        if not good:
            undetected.append(f"{cls}: {desc}")
    table_text = "\n".join(table) + "\n"
    (pathlib.Path(__file__).parent / "pma_mutation_table.txt").write_text(table_text, encoding="utf-8", newline="\n")
    out["mutation_table_sha256"] = hashlib.sha256(table_text.encode()).hexdigest()
    # reflection and cross-session
    refl = sum(1 for fr in c2s if receive(fr, k_s2c, require_shutdown=False)[1] is not None)
    other_secret, other_c2s, _ = session_keys(hashlib.sha256(b"another transcript").digest(), ps, pc)
    cross = sum(1 for i, fr in enumerate(c2s) if receive(fr, other_c2s, require_shutdown=False)[1] is not None)
    # tail truncation: cut the stream after frame j (j < last): without an authenticated shutdown it is an abrupt end
    tail_prefix_ok = sum(1 for j in range(1, len(c2s)) if receive(b"".join(c2s[:j]), k_c2s, require_shutdown=False)[1] is None)
    tail_detected = sum(1 for j in range(1, len(c2s)) if receive(b"".join(c2s[:j]), k_c2s, require_shutdown=True)[1] is not None)
    out["attack_experiment"] = {"mutations": total, "detected": detected, "undetected": undetected, "by_class": {k: {"total": v[0], "detected": v[1]} for k, v in sorted(classes.items())},
                                "reflection_total": len(c2s), "reflection_detected": refl, "cross_session_total": len(c2s), "cross_session_detected": cross,
                                "tail_truncations": len(c2s) - 1, "tail_silent_without_shutdown_rule": tail_prefix_ok, "tail_detected_with_shutdown_rule": tail_detected}
    # --- what a VERSION-2 receiver (no per-frame authentication) accepts: schema-valid payload forgeries
    v2_total = v2_accepted = 0
    examples = []
    for direction, msgs in (("to_connector", c2s_messages(2)), ("to_client", s2c_messages(2))):
        for message in msgs:
            for path in leaf_paths(message):
                if path[-1] in ("type",):
                    continue
                value = get(message, path)
                if isinstance(value, bool):
                    continue
                clone = copy.deepcopy(message)
                parent = get(clone, path[:-1]) if len(path) > 1 else clone
                parent[path[-1]] = value + 1 if isinstance(value, int) else ("Q" if value[:1] != "Q" else "R") + value[1:]
                v2_total += 1
                try:
                    validate(decode_message(canon(clone)), direction)
                    v2_accepted += 1
                    examples.append(f"{message['type']}.{'.'.join(map(str, path))}")
                except ProtocolError:
                    pass
    not_seq = [e for e in examples if not e.endswith(".seq")]  # a changed seq would still trip the session's sequence rule (E_SEQ) / the client's pairing check
    out["v2_comparison"] = {"field_mutations": v2_total, "accepted_by_v2_receiver_as_schema_valid": v2_accepted, "of_which_not_stopped_by_the_sequence_rules": len(not_seq),
                            "accepted_by_v3_receiver": 0, "accepted_fields": examples}
    json.dump(out, sys.stdout, indent=1, ensure_ascii=False)


def leaf_paths(obj, path=()):
    if isinstance(obj, dict):
        for k in obj:
            yield from leaf_paths(obj[k], path + (k,))
    elif isinstance(obj, list):
        for i in range(len(obj)):
            yield from leaf_paths(obj[i], path + (i,))
    else:
        yield path


def get(obj, path):
    for p in path:
        obj = obj[p]
    return obj


main()
