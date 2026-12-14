#!/usr/bin/env python3
import bisect
from concurrent.futures import ThreadPoolExecutor
import random
import socket
import struct
import subprocess
import time

HOST = "127.0.0.1"
PORT = 2525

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
            f"first={val!r}, raw_hex={payload.hex()}"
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
    """Clear any existing keys so tests run cleanly against an already-running server."""
    sock.sendall(encode_cmd([b"keys"]))
    res = read_res(sock)
    if res[0] != "arr":
        raise AssertionError(f"Expected TAG_ARR from keys, got {res!r}")
    existing = [item[1] for item in res[1]]
    for i in range(0, len(existing), 500):
        chunk = existing[i : i + 500]
        raw = b"".join(encode_cmd([b"del", k]) for k in chunk)
        sock.sendall(raw)
        for _ in chunk:
            read_res(sock)
    return len(existing)


def get_server_rss_mb() -> str:
    try:
        out = subprocess.check_output(["pgrep", "-x", "server"], text=True).strip()
        pid = out.splitlines()[0]
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return f"{int(line.split()[1]) / 1024:.2f} MB"
    except Exception:
        pass
    return "unknown"


class ZSetOracle:
    """Exact reference model for (score, name) ordering and member -> score map."""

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


def run_edge_and_type_tests(sock: socket.socket) -> int:
    cmds: list[tuple[list[bytes], tuple]] = [
        # Missing key behaves as empty zset (k_empty_zset)
        ([b"zscore", b"no_such_zset", b"alice"], NIL_VAL),
        ([b"zrem", b"no_such_zset", b"alice"], ("int", 0)),
        ([b"zquery", b"no_such_zset", b"0", b"", b"0", b"10"], ("arr", [])),
        ([b"zquery", b"no_such_zset", b"0", b"", b"-5", b"10"], ("arr", [])),
        # Type mismatches (ERR_BAD_TYP = 3)
        ([b"set", b"str_key", b"hello"], NIL_VAL),
        ([b"zadd", b"str_key", b"1.5", b"a"], ("err", ERR_BAD_TYP, b"expect zset")),
        ([b"zrem", b"str_key", b"a"], ("err", ERR_BAD_TYP, b"expect zset")),
        ([b"zscore", b"str_key", b"a"], ("err", ERR_BAD_TYP, b"expect zset")),
        ([b"zquery", b"str_key", b"0", b"", b"0", b"2"], ("err", ERR_BAD_TYP, b"expect zset")),
        ([b"zadd", b"zset_key", b"10", b"m1"], ("int", 1)),
        ([b"get", b"zset_key"], ("err", ERR_BAD_TYP, b"not a string value")),
        ([b"set", b"zset_key", b"overwrite"], ("err", ERR_BAD_TYP, b"a non-string value exists")),
        # Bad numeric arguments (ERR_BAD_ARG = 4)
        ([b"zadd", b"zset_key", b"not_a_float", b"m2"], ("err", ERR_BAD_ARG, b"expect float")),
        ([b"zadd", b"zset_key", b"nan", b"m2"], ("err", ERR_BAD_ARG, b"expect float")),
        ([b"zadd", b"zset_key", b"10abc", b"m2"], ("err", ERR_BAD_ARG, b"expect float")),
        ([b"zquery", b"zset_key", b"nan", b"", b"0", b"2"], ("err", ERR_BAD_ARG, b"expect fp number")),
        ([b"zquery", b"zset_key", b"0", b"", b"1.5", b"2"], ("err", ERR_BAD_ARG, b"expect int")),
        ([b"zquery", b"zset_key", b"0", b"", b"0", b"xyz"], ("err", ERR_BAD_ARG, b"expect int")),
        # Wrong arity -> ERR_UNKNOWN = 1
        ([b"zadd", b"zset_key", b"1"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zrem", b"zset_key"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zscore", b"zset_key"], ("err", ERR_UNKNOWN, b"unknown command")),
        ([b"zquery", b"zset_key", b"0", b"", b"0"], ("err", ERR_UNKNOWN, b"unknown command")),
        # Tie-breaking, negative scores, empty/binary names, limit <= 0
        ([b"zadd", b"zset_key", b"-42.5", b"neg"], ("int", 1)),
        ([b"zadd", b"zset_key", b"10", b"m0"], ("int", 1)),  # ties with m1 at score 10
        ([b"zadd", b"zset_key", b"10", b"m1"], ("int", 0)),  # idempotent update
        ([b"zadd", b"zset_key", b"0", b"bin\x00name"], ("int", 1)),
        ([b"zscore", b"zset_key", b"bin\x00name"], ("dbl", 0.0)),
        ([b"zquery", b"zset_key", b"-100", b"", b"0", b"0"], ("arr", [])),
        ([b"zquery", b"zset_key", b"-100", b"", b"0", b"-3"], ("arr", [])),
        (
            [b"zquery", b"zset_key", b"-100", b"", b"0", b"10"],
            (
                "arr",
                [
                    ("str", b"neg"), ("dbl", -42.5),
                    ("str", b"bin\x00name"), ("dbl", 0.0),
                    ("str", b"m0"), ("dbl", 10.0),
                    ("str", b"m1"), ("dbl", 10.0),
                ],
            ),
        ),
        # Odd limit (3 -> emits 2 pairs = 4 elements)
        (
            [b"zquery", b"zset_key", b"10", b"m0", b"0", b"3"],
            (
                "arr",
                [
                    ("str", b"m0"), ("dbl", 10.0),
                    ("str", b"m1"), ("dbl", 10.0),
                ],
            ),
        ),
        # Cleanup
        ([b"del", b"str_key"], ("int", 1)),
        ([b"del", b"zset_key"], ("int", 1)),
        ([b"del", b"zset_key"], ("int", 0)),
        ([b"keys"], ("arr", [])),
    ]
    return send_and_check(sock, cmds)


def concurrent_zset_worker(worker_id: int, ops_per_worker: int) -> int:
    rng = random.Random(5000 + worker_id)
    zkey = f"w_zset_{worker_id}".encode()
    members = [f"m_{i:04d}".encode() for i in range(400)]
    oracle = ZSetOracle()
    executed = 0

    with socket.create_connection((HOST, PORT), timeout=20.0) as sock:
        batch = []
        for _ in range(ops_per_worker):
            op = rng.choices(["zadd", "zscore", "zrem", "zquery"], weights=[40, 25, 20, 15])[0]
            m = rng.choice(members)

            if op == "zadd":
                sc = float(rng.choice([-10, 0, 1, 2, 3, 5, 10, 42, 100]))
                added = oracle.zadd(m, sc)
                batch.append(([b"zadd", zkey, f"{sc}".encode(), m], ("int", added)))
            elif op == "zscore":
                batch.append(([b"zscore", zkey, m], oracle.zscore(m)))
            elif op == "zrem":
                removed = oracle.zrem(m)
                batch.append(([b"zrem", zkey, m], ("int", removed)))
            else:
                sc = float(rng.choice([-15, 0, 2, 5, 50, 200]))
                off = rng.randint(-5, 5)
                lim = rng.choice([2, 4, 6, 10])
                expected = oracle.zquery(sc, m, off, lim)
                batch.append(
                    (
                        [b"zquery", zkey, f"{sc}".encode(), m, str(off).encode(), str(lim).encode()],
                        expected,
                    )
                )

            if len(batch) == 200:
                executed += send_and_check(sock, batch)
                batch.clear()

        if batch:
            executed += send_and_check(sock, batch)

        # Delete entire ZSet at once (exercises entry_del -> zset_clear)
        if oracle.scores:
            executed += send_and_check(sock, [([b"del", zkey], ("int", 1))])

    return executed


def main() -> None:
    rng = random.Random(42)
    total_ops = 0
    t_start = time.perf_counter()

    try:
        with socket.create_connection((HOST, PORT), timeout=20.0) as sock:
            cleared = flush_db(sock)
            print(
                f"Connected to {HOST}:{PORT} (cleared {cleared} leftover keys) "
                f"| Initial server RSS: {get_server_rss_mb()}"
            )

            # 1. Edge cases, type errors, bad arguments, tie-breakers
            ops = run_edge_and_type_tests(sock)
            total_ops += ops
            print(f"[PASS] Edge cases, type errors & tie-breakers ({ops} ops)")

            # 2. Build a 20,000-member ZSet with heavy score collisions & updates
            t0 = time.perf_counter()
            step_ops = 0
            oracle = ZSetOracle()
            zkey = b"main_leaderboard"
            member_pool = [f"player_{i:05d}".encode() for i in range(20_000)]

            batch = []
            for m in member_pool:
                sc = float(rng.randint(-250, 249))
                added = oracle.zadd(m, sc)
                batch.append(([b"zadd", zkey, f"{sc}".encode(), m], ("int", added)))
                if len(batch) == 500:
                    step_ops += send_and_check(sock, batch)
                    batch.clear()
            if batch:
                step_ops += send_and_check(sock, batch)

            # 30,000 mixed score updates, zscore, and zrem
            for _ in range(30_000):
                op = rng.choices(["zadd", "zscore", "zrem"], weights=[45, 35, 20])[0]
                m = rng.choice(member_pool)
                if op == "zadd":
                    sc = float(rng.randint(-250, 249))
                    added = oracle.zadd(m, sc)
                    batch.append(([b"zadd", zkey, f"{sc}".encode(), m], ("int", added)))
                elif op == "zscore":
                    batch.append(([b"zscore", zkey, m], oracle.zscore(m)))
                else:
                    removed = oracle.zrem(m)
                    batch.append(([b"zrem", zkey, m], ("int", removed)))

                if len(batch) == 500:
                    step_ops += send_and_check(sock, batch)
                    batch.clear()
            if batch:
                step_ops += send_and_check(sock, batch)

            total_ops += step_ops
            dt = time.perf_counter() - t0
            print(
                f"[PASS] 20k-member ZSet inserts/updates/deletes ({step_ops:,} ops) in {dt:.2f}s "
                f"({step_ops / dt:,.0f} ops/s) | RSS: {get_server_rss_mb()}"
            )

            # 3. Exhaustive zquery range, offset (positive & negative), and pagination checks
            t0 = time.perf_counter()
            step_ops = 0
            batch = []
            for _ in range(5_000):
                mode = rng.choice(["existing", "boundary", "out_of_bounds"])
                if mode == "existing" and oracle.sorted_tuples:
                    sc, m = rng.choice(oracle.sorted_tuples)
                    off = rng.randint(-20, 20)
                elif mode == "boundary":
                    sc = float(rng.choice([-300, -250, 0, 249, 300]))
                    m = rng.choice([b"", b"player_00000", b"player_19999", b"zzz"])
                    off = rng.randint(-10, 10)
                else:
                    sc = 0.0
                    m = b""
                    off = rng.choice([-50_000, 50_000])

                lim = rng.choice([1, 2, 5, 10, 20, 50])
                expected = oracle.zquery(sc, m, off, lim)
                batch.append(
                    (
                        [b"zquery", zkey, f"{sc}".encode(), m, str(off).encode(), str(lim).encode()],
                        expected,
                    )
                )
                if len(batch) == 250:
                    step_ops += send_and_check(sock, batch)
                    batch.clear()
            if batch:
                step_ops += send_and_check(sock, batch)

            # Full scan of remaining ZSet in one zquery call
            full_expected = oracle.zquery(-1e9, b"", 0, len(oracle.sorted_tuples) * 2 + 10)
            step_ops += send_and_check(
                sock,
                [
                    (
                        [b"zquery", zkey, b"-1e9", b"", b"0", str(len(oracle.sorted_tuples) * 2 + 10).encode()],
                        full_expected,
                    )
                ],
            )

            # Delete the entire ZSet and verify clean empty state
            step_ops += send_and_check(
                sock,
                [
                    ([b"del", zkey], ("int", 1)),
                    ([b"zscore", zkey, member_pool[0]], NIL_VAL),
                    ([b"keys"], ("arr", [])),
                ],
            )
            total_ops += step_ops
            dt = time.perf_counter() - t0
            print(
                f"[PASS] 5,001 `zquery` seek/offset/pagination checks + `zset_clear` in {dt:.2f}s "
                f"| RSS after delete: {get_server_rss_mb()}"
            )

        # 4. Concurrent multi-client ZSet stress (16 workers x 4,000 ops each)
        t0 = time.perf_counter()
        workers = 16
        ops_each = 4_000
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(concurrent_zset_worker, w, ops_each) for w in range(workers)]
            conc_ops = sum(f.result() for f in futures)
        total_ops += conc_ops
        dt = time.perf_counter() - t0
        print(
            f"[PASS] {workers} concurrent ZSet clients ({conc_ops:,} exact ops) in {dt:.2f}s "
            f"| Final RSS: {get_server_rss_mb()}"
        )

        elapsed = time.perf_counter() - t_start
        print(
            f"\nALL {total_ops:,} OPERATIONS PASSED in {elapsed:.2f}s "
            f"(avg {total_ops / elapsed:,.0f} ops/s)"
        )
    finally:
        # Leave the running server clean even if an assertion failed mid-run
        try:
            with socket.create_connection((HOST, PORT), timeout=5.0) as cleanup_sock:
                flush_db(cleanup_sock)
        except Exception:
            pass


if __name__ == "__main__":
    main()