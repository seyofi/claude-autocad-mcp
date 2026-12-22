"""KG-1 amendment: SCRATCH reference computation and validation (design evidence only; not project code).
Prints JSON with the amended vectors, an independent manual-canonicalisation cross-check, and an exhaustive parameter-mutation
experiment comparing the accepted (v1) proof construction with the proposed (v2) transcript-bound construction."""
import base64
import copy
import hashlib
import pathlib
import hmac
import json
import struct
import sys

sys.stdout.reconfigure(encoding="utf-8")
K = bytes(range(32))
NC, NS, SID = bytes(range(0x40, 0x60)), bytes(range(0x60, 0x80)), bytes(range(0x10, 0x20))
PID_CLIENT, PID_CONNECTOR = 4242, 1717


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


HELLO = {"client": {"name": "claude-cad-bridge-server", "pid": PID_CLIENT, "version": "0.1.0"}, "id": "00000000-0000-4000-8000-000000000001",
         "nonce_c": b64u(NC), "type": "hello", "v": [2], "want_class": "READ"}  # fmt: skip
ACK = {"build": "0.0.0-g1a+fake", "caps": ["cancel", "cursor"], "id": HELLO["id"],
       "limits": {"max_frame": 1048576, "max_inflight": 1, "ping_ms": 5000, "read_scanned": 50000, "read_returned": 5000},
       "max_class": "READ", "nonce_s": b64u(NS), "pid": PID_CONNECTOR, "session_id": b64u(SID), "type": "hello_ack", "v": 2}  # fmt: skip


def canon_json(obj) -> bytes:  # implementation 1: the standard library
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def canon_manual(obj) -> bytes:  # implementation 2: hand-written serialiser (independent code path)
    def s(x):
        if isinstance(x, bool):
            return "true" if x else "false"
        if x is None:
            return "null"
        if isinstance(x, int):
            return str(x)
        if isinstance(x, str):
            out = ['"']
            for ch in x:
                o = ord(ch)
                out.append({'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(ch, ch if o >= 0x20 else "\\u%04x" % o))
            out.append('"')
            return "".join(out)
        if isinstance(x, list):
            return "[" + ",".join(s(i) for i in x) + "]"
        return "{" + ",".join(s(k) + ":" + s(x[k]) for k in sorted(x)) + "}"
    return s(obj).encode("utf-8")


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def transcript(hello, ack, canon=canon_json) -> bytes:
    h = canon(hello)
    a = canon({k: v for k, v in ack.items() if k != "proof_s"})  # the connector's own proof is never part of its own input
    return hashlib.sha256(b"CCB2-TRANSCRIPT\x00" + u32(len(h)) + h + u32(len(a)) + a).digest()


def v2_proofs(hello, ack, pid_connector=PID_CONNECTOR, pid_client=PID_CLIENT, canon=canon_json):
    t = transcript(hello, ack, canon)
    ps = hmac.new(K, b"CCB2-S\x00" + t + u32(pid_connector) + u32(pid_client), hashlib.sha256).digest()
    pc = hmac.new(K, b"CCB2-C\x00" + t + ps + u32(pid_client) + u32(pid_connector), hashlib.sha256).digest()
    ok = hmac.new(K, b"CCB2-OK\x00" + t + ps + pc, hashlib.sha256).digest()
    return t, ps, pc, ok


def v1_proofs(hello, ack):
    """The accepted (G1A / CCB-IPC/1) construction: covers nonces, session id and pids only."""
    nc, ns, sid = (base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)) for x in (hello["nonce_c"], ack["nonce_s"], ack["session_id"]))
    pid_cl, pid_co = hello["client"]["pid"], ack["pid"]
    ps = hmac.new(K, b"CCB1-S\x00" + nc + ns + sid + struct.pack(">II", pid_co, pid_cl), hashlib.sha256).digest()
    pc = hmac.new(K, b"CCB1-C\x00" + ns + nc + sid + struct.pack(">II", pid_cl, pid_co), hashlib.sha256).digest()
    return ps, pc


def leaves(obj, path=()):
    if isinstance(obj, dict):
        for k in obj:
            yield from leaves(obj[k], path + (k,))
    elif isinstance(obj, list):
        for i in range(len(obj)):
            yield from leaves(obj[i], path + (i,))
    else:
        yield path


def get(obj, path):
    for p in path:
        obj = obj[p]
    return obj


def mutations(root_name, obj):
    """Yield (description, mutated_copy) for every leaf (changed value), every field removal, array edits and an added unknown field."""
    for path in leaves(obj):
        value = get(obj, path)
        clone = copy.deepcopy(obj)
        parent = get(clone, path[:-1]) if len(path) > 1 else clone
        if isinstance(value, bool):
            continue
        parent[path[-1]] = value + 1 if isinstance(value, int) else ("Q" if value[:1] != "Q" else "R") + value[1:]
        yield f"{root_name}.{'.'.join(map(str, path))} changed", clone
    def containers(o, path=()):
        if isinstance(o, dict):
            yield path, o
            for k in o:
                yield from containers(o[k], path + (k,))
        elif isinstance(o, list):
            yield path, o
            for i in range(len(o)):
                yield from containers(o[i], path + (i,))
    for path, container in containers(obj):
        label = f"{root_name}.{'.'.join(map(str, path)) or '<root>'}"
        if isinstance(container, dict):
            for k in list(container):
                clone = copy.deepcopy(obj)
                del (get(clone, path) if path else clone)[k]
                yield f"{label}.{k} removed", clone
            clone = copy.deepcopy(obj)
            (get(clone, path) if path else clone)["zz_unknown"] = 1
            yield f"{label} + unknown field", clone
        else:
            clone = copy.deepcopy(obj)
            (get(clone, path) if path else clone).append("cursor" if label.endswith("caps") else 1)
            yield f"{label} + element", clone
            if len(container) > 1:
                clone = copy.deepcopy(obj)
                (get(clone, path)).reverse()
                yield f"{label} reordered", clone
                clone = copy.deepcopy(obj)
                (get(clone, path)).pop()
                yield f"{label} - element", clone


def main():
    t, ps, pc, ok = v2_proofs(HELLO, ACK)
    t2, ps2, pc2, ok2 = v2_proofs(HELLO, ACK, canon=canon_manual)
    assert (t, ps, pc, ok) == (t2, ps2, pc2, ok2), "two canonicalisers disagree"
    h, a = canon_json(HELLO), canon_json(ACK)
    v1s, v1c = v1_proofs(HELLO, ACK)
    out = {
        "H_canonical": h.decode(), "H_len": len(h), "A_canonical": a.decode(), "A_len": len(a),
        "T_hex": t.hex(), "proof_s": b64u(ps), "proof_c": b64u(pc), "ok_proof": b64u(ok),
        "proof_s_hex": ps.hex(), "proof_c_hex": pc.hex(),
        "v1_proof_s": b64u(v1s), "v1_proof_c": b64u(v1c),
        "reflection_differs": ps != pc, "two_canonicalisers_agree": True,
    }
    # exhaustive mutation experiment
    rows, v2_detected, v1_detected, total = [], 0, 0, 0
    table_lines = []
    v1_missed = []
    for root, obj in (("hello", HELLO), ("hello_ack", ACK)):
        for desc, mutated in mutations(root, obj):
            hello_m, ack_m = (mutated, ACK) if root == "hello" else (HELLO, mutated)
            total += 1
            tm, psm, pcm, okm = v2_proofs(hello_m, ack_m)
            d2 = psm != ps and pcm != pc and okm != ok and tm != t
            try:
                v1sm, v1cm = v1_proofs(hello_m, ack_m)
                d1 = v1sm != v1s or v1cm != v1c
            except Exception:
                d1 = True  # structurally broken for the v1 verifier (it needs the field) - counts as detected
            table_lines.append(f"{total:02d}|{desc}|{b64u(psm)}|{'v2:detected' if d2 else 'v2:MISSED'}|{'v1:detected' if d1 else 'v1:UNDETECTED'}")
            v2_detected += d2
            v1_detected += d1
            if not d1:
                v1_missed.append(desc)
            if len(rows) < 14 and (desc.startswith("hello_ack.max_class") or desc.startswith("hello.v") or "limits.max_frame" in desc or desc.endswith("caps reordered")
                                    or desc.startswith("hello.want_class") or desc.startswith("hello_ack.build") or desc.startswith("hello_ack.v ") or "caps - element" in desc):
                rows.append({"mutation": desc, "T_prefix": tm.hex()[:12], "proof_s_prefix": b64u(psm)[:10], "v2_detected": d2, "v1_detected": d1})
    table = "\n".join(table_lines) + "\n"
    out["mutation_table_sha256"] = hashlib.sha256(table.encode()).hexdigest()
    pathlib.Path("kg1_mutation_table.txt").write_text(table, encoding="utf-8", newline="\n")
    out["mutation_total"], out["v2_detected"], out["v1_detected"], out["v1_undetected_count"] = total, v2_detected, v1_detected, total - v1_detected
    out["v1_undetected_examples"] = v1_missed[:60]
    out["sample_rows"] = rows
    # role / domain separation checks
    out["swap_roles_rejected"] = b64u(hmac.new(K, b"CCB2-C\x00" + t + ps + u32(PID_CLIENT) + u32(PID_CONNECTOR), hashlib.sha256).digest()) != b64u(ps)
    pid_swapped = v2_proofs(HELLO, ACK, pid_connector=PID_CLIENT, pid_client=PID_CONNECTOR)
    out["pid_order_matters"] = pid_swapped[1] != ps
    reencoded = json.loads(json.dumps(HELLO, indent=3))  # same message, different whitespace/key order on the wire
    out["benign_reencoding_same_T"] = v2_proofs(reencoded, ACK)[0] == t
    out["v1_proofs_under_v2_label_fail"] = b64u(v1s) != b64u(ps) and b64u(v1c) != b64u(pc)
    json.dump(out, sys.stdout, indent=1, ensure_ascii=False)


main()
