import bisect
from concurrent.futures import ThreadPoolExecutor
import os
import random
import socket
import struct
import subprocess
import time

HOST = "127.0.0.1"
PORT = 2525
TARGET_RSS_MB = 28.0  # Pushes server memory into the 25-30+ MB range

# TLV tags
TAG_NIL = 0
TAG_ERR = 1
TAG_STR = 2
TAG_INT = 3
TAG_DBL = 4
TAG_ARR = 5

# Error codes
ERR_UNKNOWN = 1
ERR_TOO_BIG = 2
ERR_BAD_TYP = 3
ERR_BAD_ARG = 4

NIL_VAL = ("nil", None)


def encode_cmd(args: list[bytes]) -> bytes:
    body = struct.pack("<I", len(args))
    for arg in args:
        body += struct.pack("<I", len(arg)) + arg
    return struct.pack("<I", len(body)) + body


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF from server")
        buf.extend(chunk)
    return bytes(buf)


def decode_tlv(buf: bytes, offset: int = 0) -> tuple[tuple, int]:
    if offset >= len(buf):
        raise AssertionError("Truncated TLV payload")
    tag = buf[offset]
    offset += 1

    if tag == TAG_NIL:
        return NIL_VAL, offset

    if tag == TAG_ERR:
        if offset + 8 > len(buf):
            raise AssertionError("Truncated TAG_ERR header")
        code, msg_len = struct.unpack_from("<II", buf, offset)
        offset += 8
        if offset + msg_len > len(buf):
            raise AssertionError("Truncated TAG_ERR message")
        return ("err", code, buf[offset : offset + msg_len]), offset + msg_len

    if tag == TAG_STR:
        if offset + 4 > len(buf):
            raise AssertionError("Truncated TAG_STR length")
        (slen,) = struct.unpack_from("<I", buf, offset)
        offset += 4
        if offset + slen > len(buf):
            raise AssertionError("Truncated TAG_STR data")
        return ("str", buf[offset : offset + slen]), offset + slen

    if tag == TAG_INT:
        if offset + 8 > len(buf):
            raise AssertionError("Truncated TAG_INT")
        (val,) = struct.unpack_from("<q", buf, offset)
        return ("int", val), offset + 8

    if tag == TAG_DBL:
        if offset + 8 > len(buf):
            raise AssertionError("Truncated TAG_DBL")
        (val,) = struct.unpack_from("<d", buf, offset)
        return ("dbl", val), offset + 8

    if tag == TAG_ARR:
        if offset + 4 > len(buf):
            raise AssertionError("Truncated TAG_ARR length")
        (count,) = struct.unpack_from("<I", buf, offset)
        offset += 4
        items = []
        for _ in range(count):
            item, offset = decode_tlv(buf, offset)
            items.append(item)
        return ("arr", items), offset

    raise AssertionError(f"Unknown TLV tag: {tag}")


def read_res(sock: socket.socket) -> tuple:
    (resp_len,) = struct.unpack("<I", recv_exact(sock, 4))
    if resp_len < 1:
        raise AssertionError(f"Invalid empty response frame: {resp_len}")
    payload = recv_exact(sock, resp_len)
    val, consumed = decode_tlv(payload, 0)
    if consumed != resp_len:
        raise AssertionError(
            f"Frame length mismatch: header={resp_len}, parsed={consumed}, "
            f"first={val!r}, raw_hex={payload[:64].hex()}"
        )
    return val


def send_and_check(sock: socket.socket, batch: list[tuple[list[bytes], tuple]]) -> int:
    raw = b"".join(encode_cmd(cmd) for cmd, _ in batch)
    sock.sendall(raw)
    for cmd, expected in batch:
        actual = read_res(sock)
        if actual != expected:
            raise AssertionError(f"Mismatch on {cmd}: expected {expected!r}, got {actual!r}")
    return len(batch)


def flush_db(sock: socket.socket) -> int:
    sock.sendall(encode_cmd([b"keys"]))
    res = read_res(sock)
    if res[0] != "arr":
        raise AssertionError(f"Expected TAG_ARR from keys, got {res!r}")
    existing = [item[1] for item in res[1]]
    for i in range(0, len(existing), 2000):
        chunk = existing[i : i + 2000]
        sock.sendall(b"".join(encode_cmd([b"del", k]) for k in chunk))
        for _ in chunk:
            read_res(sock)
    return len(existing)


def get_server_rss_mb() -> float:
    try:
        out = subprocess.check_output(["pgrep", "-x", "server"], text=True).strip()
        pid = out.splitlines()[0]
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except Exception:
        pass
    return -1.0


def fmt_rss() -> str:
    mb = get_server_rss_mb()
    return f"{mb:.2f} MB" if mb >= 0 else "unknown"


class ZSetOracle:
    def __init__(self) -> None:
        self.scores: dict[bytes, float] = {}
        self.sorted_tuples: list[tuple[float, bytes]] = []

    def zadd(self, name: bytes, score: float) -> int:
        if score == 0.0:
            score = 0.0
        if name in self.scores:
            old = self.scores[name]
            if old != score:
                idx = bisect.bisect_left(self.sorted_tuples, (old, name))
                assert self.sorted_tuples[idx] == (old, name)
                self.sorted_tuples.pop(idx)
                bisect.insort(self.sorted_tuples, (score, name))
                self.scores[name] = score
            return 0
        self.scores[name] = score
        bisect.insort(self.sorted_tuples, (score, name))
        return 1

    def zrem(self, name: bytes) -> int:
        if name not in self.scores:
            return 0
        old = self.scores.pop(name)
        idx = bisect.bisect_left(self.sorted_tuples, (old, name))
        assert self.sorted_tuples[idx] == (old, name)
        self.sorted_tuples.pop(idx)
        return 1

    def zscore(self, name: bytes) -> tuple:
        if name not in self.scores:
            return NIL_VAL
        return ("dbl", self.scores[name])

    def zquery(self, score: float, name: bytes, offset: int, limit: int) -> tuple:
        if limit <= 0:
            return ("arr", [])
        if score == 0.0:
            score = 0.0
        base = bisect.bisect_left(self.sorted_tuples, (score, name))
        if base == len(self.sorted_tuples):
            return ("arr", [])
        idx = base + offset
        if idx < 0 or idx >= len(self.sorted_tuples):
            return ("arr", [])
        out = []
        n = 0
        while idx < len(self.sorted_tuples) and n < limit:
            sc, nm = self.sorted_tuples[idx]
            out.append(("str", nm))
            out.append(("dbl", sc))
            idx += 1
            n += 2
        return ("arr", out)


def test_all_errors_and_malformed_frames(sock: socket.socket) -> int:
    cmds: list[tuple[list[bytes], tuple]] = [
        # 1. Missing keys behave like empty ZSets (k_empty_zset)
        ([b"get", b"missing"], NIL_VAL),
        ([b"del", b"missing"], ("int", 0)),
        ([b"zscore", b"missing_z", b"m"], NIL_VAL),
        ([b"zrem", b"missing_z", b"m"], ("int", 0)),
        ([b"zquery", b"missing_z", b"0", b"", b"0", b"10"], ("arr", [])),
        ([b"zquery", b"missing_z", b"0", b"", b"-5", b"10"], ("arr", [])),

        # 2. ERR_UNKNOWN (1): empty/unknown commands & wrong arities for every command
        ([], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b""], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"bogus"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"GET", b"k"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"get"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"get", b"k", b"extra"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"set"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"set", b"k"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"set", b"k", b"v", b"extra"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"del"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"del", b"k", b"extra"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"keys", b"extra"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zadd"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zadd", b"z"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zadd", b"z", b"1"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zadd", b"z", b"1", b"m", b"extra"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zrem"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zrem", b"z"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zrem", b"z", b"m", b"extra"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zscore"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zscore", b"z"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zscore", b"z", b"m", b"extra"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zquery"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zquery", b"z", b"0", b"", b"0"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zquery", b"z", b"0", b"", b"0", b"1", b"extra"], ("err", ERR_UNKNOWN, b"unknown command")),

        # 3. ERR_BAD_TYP (3): T_STR vs T_ZSET type mismatches
        ([b"set", b"s_key", b"val"], NIL_VAL),
        ([b"zadd", b"s_key", b"1.0", b"m"], ("err", ERR_BAD_TYP, b"expect zset")),
        ([b"zrem", b"s_key", b"m"], ("err", ERR_BAD_TYP, b"expect zset")),
        ([b"zscore", b"s_key", b"m"], ("err", ERR_BAD_TYP, b"expect zset")),
        ([b"zquery", b"s_key", b"0", b"", b"0", b"2"], ("err", ERR_BAD_TYP, b"expect zset")),
        ([b"zadd", b"z_key", b"1.0", b"m"], ("int", 1)),
        ([b"get", b"z_key"], ("err", ERR_BAD_TYP, b"not a string value")),
        ([b"set", b"z_key", b"val"], ("err", ERR_BAD_TYP, b"a non-string value exists")),

        # 4. ERR_BAD_ARG (4): bad floats, NaN, trailing garbage, bad ints, int64 overflow
        ([b"zadd", b"z_key", b"", b"m"], ("err", ERR_BAD_ARG, b"expect float")),
        ([b"zadd", b"z_key", b"nan", b"m"], ("err", ERR_BAD_ARG, b"expect float")),
        ([b"zadd", b"z_key", b"-NaN", b"m"], ("err", ERR_BAD_ARG, b"expect float")),
        ([b"zadd", b"z_key", b"--1.0", b"m"], ("err", ERR_BAD_ARG, b"expect float")),
        ([b"zadd", b"z_key", b"12.3xyz", b"m"], ("err", ERR_BAD_ARG, b"expect float")),
        ([b"zquery", b"z_key", b"", b"", b"0", b"2"], ("err", ERR_BAD_ARG, b"expect fp number")),
        ([b"zquery", b"z_key", b"nan", b"", b"0", b"2"], ("err", ERR_BAD_ARG, b"expect fp number")),
        ([b"zquery", b"z_key", b"1.5abc", b"", b"0", b"2"], ("err", ERR_BAD_ARG, b"expect fp number")),
        ([b"zquery", b"z_key", b"0", b"", b"", b"2"], ("err", ERR_BAD_ARG, b"expect int")),
        ([b"zquery", b"z_key", b"0", b"", b"1.5", b"2"], ("err", ERR_BAD_ARG, b"expect int")),
        ([b"zquery", b"z_key", b"0", b"", b"999999999999999999999", b"2"], ("err", ERR_BAD_ARG, b"expect int")),
        ([b"zquery", b"z_key", b"0", b"", b"0", b""], ("err", ERR_BAD_ARG, b"expect int")),
        ([b"zquery", b"z_key", b"0", b"", b"0", b"2abc"], ("err", ERR_BAD_ARG, b"expect int")),
        ([b"zquery", b"z_key", b"0", b"", b"0", b"-999999999999999999999"], ("err", ERR_BAD_ARG, b"expect int")),

        # Cleanup
        ([b"del", b"s_key"], ("int", 1)),
        ([b"del", b"z_key"], ("int", 1)),
    ]
    ops = send_and_check(sock, cmds)

    # 5. Malformed wire frames -> server must drop the offending socket without crashing
    bad_frames = [
        struct.pack("<I", (32 << 20) + 1),                    # len > k_max_msg
        struct.pack("<II", 4, 200_001),                       # nstr > k_max_args
        struct.pack("<III", 8, 1, 999),                       # string len past frame end
        struct.pack("<II", 5, 0) + b"\xff",                   # trailing garbage byte
    ]
    for frame in bad_frames:
        with socket.create_connection((HOST, PORT), timeout=5.0) as bad_sock:
            bad_sock.sendall(frame)
            assert bad_sock.recv(1) == b"", f"Expected server close on bad frame {frame.hex()}"
            ops += 1

    # 6. ERR_TOO_BIG (2): >32 MiB response frame & clean connection recovery afterward
    big_z = b"err_too_big_z"
    big_payload = b"X" * 4096
    batch: list[tuple[list[bytes], tuple]] = []
    for i in range(9_000):
        m = f"{i:05d}_".encode() + big_payload
        batch.append(([b"zadd", big_z, f"{i}".encode(), m], ("int", 1)))
        if len(batch) == 500:
            ops += send_and_check(sock, batch)
            batch.clear()
    if batch:
        ops += send_and_check(sock, batch)

    ops += send_and_check(
        sock,
        [
            ([b"zquery", big_z, b"-1", b"", b"0", b"20000"], ("err", ERR_TOO_BIG, b"response is too big")),
            ([b"zscore", big_z, b"00000_" + big_payload], ("dbl", 0.0)),
            ([b"del", big_z], ("int", 1)),
        ],
    )
    return ops


def test_trickle_and_mega_pipeline(sock: socket.socket) -> int:
    ops = 0
    cmds = [
        ([b"set", b"trickle_k", b"v1"], NIL_VAL),
        ([b"zadd", b"trickle_z", b"-0.0", b""], ("int", 1)),
        ([b"zadd", b"trickle_z", b"0.0", b"\x00\xff\x00"], ("int", 1)),
        ([b"zscore", b"trickle_z", b""], ("dbl", 0.0)),
        ([b"get", b"trickle_k"], ("str", b"v1")),
    ]
    wire = b"".join(encode_cmd(c) for c, _ in cmds)
    pos = 0
    while pos < len(wire):
        step = 1 if (pos % 3 == 0) else 2
        sock.sendall(wire[pos : pos + step])
        pos += step
    for cmd, expected in cmds:
        actual = read_res(sock)
        assert actual == expected, f"Trickle mismatch on {cmd}: {actual!r} != {expected!r}"
        ops += 1

    # 20,000-command mega-pipeline in one sendall
    mega_batch: list[tuple[list[bytes], tuple]] = []
    oracle = ZSetOracle()
    oracle.zadd(b"", 0.0)
    oracle.zadd(b"\x00\xff\x00", 0.0)
    for i in range(20_000):
        if i % 3 == 0:
            m = f"pipe_{i % 2500:04d}".encode()
            sc = float((i % 97) - 48)
            added = oracle.zadd(m, sc)
            mega_batch.append(([b"zadd", b"trickle_z", f"{sc}".encode(), m], ("int", added)))
        elif i % 3 == 1:
            m = f"pipe_{(i * 7) % 2500:04d}".encode()
            mega_batch.append(([b"zscore", b"trickle_z", m], oracle.zscore(m)))
        else:
            mega_batch.append(([b"zquery", b"trickle_z", b"-50", b"", b"0", b"6"], oracle.zquery(-50.0, b"", 0, 6)))

    ops += send_and_check(sock, mega_batch)
    ops += send_and_check(sock, [([b"del", b"trickle_k"], ("int", 1)), ([b"del", b"trickle_z"], ("int", 1))])
    return ops


def test_extreme_node_scale_30mb(sock: socket.socket) -> tuple[int, int]:
    """Insert massive numbers of ZSet nodes until server RSS hits >= TARGET_RSS_MB (~28-32 MB)."""
    ops = 0
    total_nodes = 0
    zkey = b"mega_zset_30mb"
    batch: list[tuple[list[bytes], tuple]] = []

    # Grow in waves of 25,000 nodes until server RSS reaches TARGET_RSS_MB (cap at 450,000 nodes)
    wave_size = 25_000
    max_nodes = 450_000
    while total_nodes < max_nodes:
        rss = get_server_rss_mb()
        if rss >= TARGET_RSS_MB and total_nodes >= 200_000:
            break
        for i in range(total_nodes, total_nodes + wave_size):
            # Mix ascending, descending, and shared scores to stress both AVL height & tie-breaking
            sc = float((i * 2654435761) % 50_000 - 25_000)
            m = f"node_{i:07d}_payload_pad".encode()
            batch.append(([b"zadd", zkey, f"{sc}".encode(), m], ("int", 1)))
            if len(batch) == 2_000:
                ops += send_and_check(sock, batch)
                batch.clear()
        if batch:
            ops += send_and_check(sock, batch)
            batch.clear()
        total_nodes += wave_size

    peak_rss = fmt_rss()

    # Verify point lookups, updates, range pagination, and deletions at peak 25-30+ MB footprint
    for probe in range(0, total_nodes, max(1, total_nodes // 2_000)):
        m = f"node_{probe:07d}_payload_pad".encode()
        expected_sc = float((probe * 2654435761) % 50_000 - 25_000)
        batch.append(([b"zscore", zkey, m], ("dbl", expected_sc)))
        if len(batch) == 500:
            ops += send_and_check(sock, batch)
            batch.clear()
    if batch:
        ops += send_and_check(sock, batch)
        batch.clear()

    # Verify deep offset jump across >200,000 AVL nodes in O(log N)
    mid_offset = total_nodes // 2
    sock.sendall(encode_cmd([b"zquery", zkey, b"-1e9", b"", str(mid_offset).encode(), b"20"]))
    qres = read_res(sock)
    ops += 1
    assert qres[0] == "arr" and len(qres[1]) == 20, f"Deep offset query failed: len={len(qres[1])}"

    # Delete 50,000 individual nodes from the huge AVL tree
    for i in range(0, 50_000):
        m = f"node_{i:07d}_payload_pad".encode()
        batch.append(([b"zrem", zkey, m], ("int", 1)))
        if len(batch) == 2_000:
            ops += send_and_check(sock, batch)
            batch.clear()
    if batch:
        ops += send_and_check(sock, batch)
        batch.clear()

    # Wipe the remaining >200,000 nodes at once via del -> zset_clear()
    ops += send_and_check(
        sock,
        [
            ([b"del", zkey], ("int", 1)),
            ([b"zscore", zkey, b"node_0060000_payload_pad"], NIL_VAL),
            ([b"keys"], ("arr", [])),
        ],
    )
    print(f"    Peak RSS at {total_nodes:,} live ZNodes: {peak_rss} -> After del: {fmt_rss()}")
    return ops, total_nodes


def test_rehash_and_adversarial_avl(sock: socket.socket) -> int:
    ops = 0
    kv: dict[bytes, bytes] = {}
    oracle = ZSetOracle()
    zkey = b"adv_avl"
    batch: list[tuple[list[bytes], tuple]] = []

    # 1. 100,000 top-level HMap keys + churn during progressive rehashing
    for i in range(100_000):
        k = f"hk_{i:06d}_{'k' * 24}".encode()
        v = f"v_{i}".encode()
        kv[k] = v
        batch.append(([b"set", k, v], NIL_VAL))
        if len(batch) == 2_000:
            ops += send_and_check(sock, batch)
            batch.clear()

    keys_list = list(kv.keys())
    for k in keys_list[:50_000]:
        del kv[k]
        batch.append(([b"del", k], ("int", 1)))
        if len(batch) == 2_000:
            ops += send_and_check(sock, batch)
            batch.clear()
    if batch:
        ops += send_and_check(sock, batch)
        batch.clear()

    # 2. Adversarial AVL: 15k ascending + 15k descending + 15k identical score 0.0 ties
    for i in range(15_000):
        m = f"asc_{i:06d}".encode()
        sc = float(i)
        oracle.zadd(m, sc)
        batch.append(([b"zadd", zkey, f"{sc}".encode(), m], ("int", 1)))
        if len(batch) == 2_000:
            ops += send_and_check(sock, batch)
            batch.clear()

    for i in range(15_000, 0, -1):
        m = f"desc_{i:06d}".encode()
        sc = float(-i)
        oracle.zadd(m, sc)
        batch.append(([b"zadd", zkey, f"{sc}".encode(), m], ("int", 1)))
        if len(batch) == 2_000:
            ops += send_and_check(sock, batch)
            batch.clear()

    for i in range(15_000):
        m = f"tie_{i:06d}".encode()
        oracle.zadd(m, 0.0)
        batch.append(([b"zadd", zkey, b"0.0", m], ("int", 1)))
        if len(batch) == 2_000:
            ops += send_and_check(sock, batch)
            batch.clear()
    if batch:
        ops += send_and_check(sock, batch)
        batch.clear()

    # 2,000 exact zquery range/offset checks across the 45k-node AVL tree
    for _ in range(2_000):
        idx = random.randint(0, len(oracle.sorted_tuples) - 1)
        sc, m = oracle.sorted_tuples[idx]
        off = random.randint(-40, 40)
        lim = random.choice([2, 10, 30])
        batch.append(
            (
                [b"zquery", zkey, f"{sc}".encode(), m, str(off).encode(), str(lim).encode()],
                oracle.zquery(sc, m, off, lim),
            )
        )
        if len(batch) == 400:
            ops += send_and_check(sock, batch)
            batch.clear()
    if batch:
        ops += send_and_check(sock, batch)
        batch.clear()

    # Drain remaining 50k HMap keys + ZSet
    for k in list(kv.keys()):
        batch.append(([b"del", k], ("int", 1)))
        if len(batch) == 2_000:
            ops += send_and_check(sock, batch)
            batch.clear()
    if batch:
        ops += send_and_check(sock, batch)
        batch.clear()

    ops += send_and_check(sock, [([b"del", zkey], ("int", 1)), ([b"keys"], ("arr", []))])
    return ops


def oracle_worker(worker_id: int, ops_per_worker: int) -> int:
    rng = random.Random(9000 + worker_id)
    zkey = f"priv_z_{worker_id}".encode()
    skey = f"priv_s_{worker_id}".encode()
    members = [f"m_{i:03d}".encode() for i in range(350)]
    oracle = ZSetOracle()
    sval: bytes | None = None
    executed = 0

    with socket.create_connection((HOST, PORT), timeout=30.0) as sock:
        batch = []
        for _ in range(ops_per_worker):
            r = rng.random()
            if r < 0.35:
                m = rng.choice(members)
                sc = float(rng.choice([-5, -0.0, 0.0, 1, 2, 2, 2, 10, 99.5]))
                added = oracle.zadd(m, sc)
                batch.append(([b"zadd", zkey, f"{sc}".encode(), m], ("int", added)))
            elif r < 0.55:
                m = rng.choice(members)
                batch.append(([b"zscore", zkey, m], oracle.zscore(m)))
            elif r < 0.72:
                m = rng.choice(members)
                rem = oracle.zrem(m)
                batch.append(([b"zrem", zkey, m], ("int", rem)))
            elif r < 0.88:
                sc = float(rng.choice([-10, 0, 2, 50]))
                m = rng.choice(members)
                off = rng.randint(-8, 8)
                lim = rng.choice([1, 4, 12])
                batch.append(
                    (
                        [b"zquery", zkey, f"{sc}".encode(), m, str(off).encode(), str(lim).encode()],
                        oracle.zquery(sc, m, off, lim),
                    )
                )
            elif r < 0.94:
                sval = os.urandom(16)
                batch.append(([b"set", skey, sval], NIL_VAL))
            else:
                batch.append(([b"get", skey], ("str", sval) if sval is not None else NIL_VAL))

            if len(batch) == 300:
                executed += send_and_check(sock, batch)
                batch.clear()

        if batch:
            executed += send_and_check(sock, batch)

        cleanup = []
        if oracle.scores:
            cleanup.append(([b"del", zkey], ("int", 1)))
        if sval is not None:
            cleanup.append(([b"del", skey], ("int", 1)))
        if cleanup:
            executed += send_and_check(sock, cleanup)

    return executed


def shared_contention_worker(worker_id: int, ops_per_worker: int) -> int:
    rng = random.Random(7000 + worker_id)
    shared_zsets = [b"hot_zset_0", b"hot_zset_1", b"hot_zset_2"]
    members = [f"hot_m_{i:03d}".encode() for i in range(150)]
    executed = 0

    with socket.create_connection((HOST, PORT), timeout=30.0) as sock:
        for _ in range(ops_per_worker // 50):
            cmds = []
            for _ in range(50):
                zk = rng.choice(shared_zsets)
                m = rng.choice(members)
                choice = rng.randint(0, 3)
                if choice == 0:
                    sc = float(rng.choice([-1, 0, 1, 2, 3]))
                    cmds.append(("zadd", [b"zadd", zk, f"{sc}".encode(), m]))
                elif choice == 1:
                    cmds.append(("zrem", [b"zrem", zk, m]))
                elif choice == 2:
                    cmds.append(("zscore", [b"zscore", zk, m]))
                else:
                    cmds.append(("zquery", [b"zquery", zk, b"-5", b"", str(rng.randint(-2, 5)).encode(), b"20"]))

            sock.sendall(b"".join(encode_cmd(c) for _, c in cmds))
            for kind, _ in cmds:
                res = read_res(sock)
                executed += 1
                if kind in ("zadd", "zrem"):
                    assert res[0] == "int" and res[1] in (0, 1)
                elif kind == "zscore":
                    assert res[0] in ("nil", "dbl")
                elif kind == "zquery":
                    assert res[0] == "arr" and len(res[1]) % 2 == 0
                    prev: tuple[float, bytes] | None = None
                    items = res[1]
                    for j in range(0, len(items), 2):
                        assert items[j][0] == "str" and items[j + 1][0] == "dbl"
                        cur = (items[j + 1][1], items[j][1])
                        if prev is not None:
                            assert prev < cur, f"Unsorted zquery output: {prev!r} >= {cur!r}"
                        prev = cur

    return executed


def main() -> None:
    random.seed(1337)
    total_ops = 0
    t_start = time.perf_counter()

    try:
        with socket.create_connection((HOST, PORT), timeout=30.0) as sock:
            cleared = flush_db(sock)
            print(
                f"Connected to {HOST}:{PORT} (cleared {cleared} leftover keys) "
                f"| Initial RSS: {fmt_rss()}"
            )

            # 1. All error codes, type mismatches, bad args, malformed frames, ERR_TOO_BIG
            t0 = time.perf_counter()
            ops = test_all_errors_and_malformed_frames(sock)
            total_ops += ops
            dt = time.perf_counter() - t0
            print(f"[PASS] 1. All errors, type checks, bad frames & ERR_TOO_BIG ({ops:,} ops) in {dt:.2f}s")

            # 2. Trickle TCP & 20k mega-pipeline
            t0 = time.perf_counter()
            ops = test_trickle_and_mega_pipeline(sock)
            total_ops += ops
            dt = time.perf_counter() - t0
            print(f"[PASS] 2. Trickle TCP & 20k mega-pipeline ({ops:,} ops) in {dt:.2f}s ({ops / dt:,.0f} ops/s)")

            # 3. Extreme node count pushing server RSS to 28-32+ MB
            t0 = time.perf_counter()
            ops, nodes = test_extreme_node_scale_30mb(sock)
            total_ops += ops
            dt = time.perf_counter() - t0
            print(
                f"[PASS] 3. Extreme scale ({nodes:,} AVL/HMap nodes, {ops:,} ops) in {dt:.2f}s "
                f"({ops / dt:,.0f} ops/s)"
            )

            # 4. 100k-key progressive rehash churn + 45k adversarial AVL & tie-cluster
            t0 = time.perf_counter()
            ops = test_rehash_and_adversarial_avl(sock)
            total_ops += ops
            dt = time.perf_counter() - t0
            print(
                f"[PASS] 4. 100k rehash churn & 45k adversarial AVL ({ops:,} ops) in {dt:.2f}s "
                f"({ops / dt:,.0f} ops/s) | RSS: {fmt_rss()}"
            )

        # 5. 32 concurrent workers (24 oracle + 8 shared-key contention)
        t0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=32) as pool:
            oracle_futs = [pool.submit(oracle_worker, w, 6_000) for w in range(24)]
            shared_futs = [pool.submit(shared_contention_worker, w, 5_000) for w in range(8)]
            conc_ops = sum(f.result() for f in oracle_futs) + sum(f.result() for f in shared_futs)
        total_ops += conc_ops
        dt = time.perf_counter() - t0
        print(
            f"[PASS] 5. 32 concurrent clients ({conc_ops:,} ops) in {dt:.2f}s "
            f"({conc_ops / dt:,.0f} ops/s) | RSS: {fmt_rss()}"
        )

        # Final clean sweep
        with socket.create_connection((HOST, PORT), timeout=10.0) as sock:
            flush_db(sock)
            send_and_check(sock, [([b"keys"], ("arr", []))])

        elapsed = time.perf_counter() - t_start
        print(
            f"\nALL {total_ops:,} OPERATIONS PASSED in {elapsed:.2f}s "
            f"(avg {total_ops / elapsed:,.0f} ops/s) | Final RSS: {fmt_rss()}"
        )
    finally:
        try:
            with socket.create_connection((HOST, PORT), timeout=5.0) as cleanup_sock:
                flush_db(cleanup_sock)
        except Exception:
            pass


if __name__ == "__main__":
    main()