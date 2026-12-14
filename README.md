# ReactorKV

A single-threaded, event-driven in-memory key-value and sorted-set server built from scratch in C/C++ on Linux sockets. Designed around compact binary framing, intrusive cache-friendly data structures, and sub-15 µs p99 loopback latency.

## Architecture

- **Non-Blocking Event Loop (`poll()`):** Single-threaded reactor loop over non-blocking TCP sockets with per-connection `incoming` and `outgoing` byte buffers, pipelined request draining, and optimistic non-blocking writes.

- **Binary Length-Prefixed & Typed Wire Protocol:** Custom length-prefixed binary request framing (`[u32 msg_len][u32 n_args][u32 len_1][bytes_1]...`) with typed TLV responses (`NIL`, `ERR`, `STR`, `INT`, `DBL`, `ARR`), eliminating delimiter scanning and ASCII integer parsing overhead.

- **Intrusive Hash Table with Incremental Rehashing:** Open-chaining hash map utilizing FNV-1a hashing and intrusive `HNode` links (`container_of`) to avoid wrapper allocations. Upon exceeding the load-factor threshold, entries migrate incrementally across subsequent lookups, insertions, and deletions (`k_rehashing_work = 128` entries per operation), amortizing resize overhead and bounding tail latency.

- **Augmented AVL Sorted Sets (`zset`):** Dual-indexed within a single `ZNode` allocation by an intrusive hash table ($O(1)$ member score lookup) and a height-balanced intrusive AVL tree augmented with subtree sizes ($O(\log M)$ rank-offset range queries via `zquery`).

- **$O(1)$ Idle Connection Management:** Intrusive circular doubly-linked list (`DList`) maintains active connections ordered by monotonic last-activity timestamps (`CLOCK_MONOTONIC`), enabling $O(1)$ recency updates on I/O, exact $O(1)$ `poll()` timeout calculation from the head node, and $O(1)$ eviction of connections exceeding the configurable idle threshold (`k_idle_timeout_ms = 30'000`).

## Supported Commands

| Command | Syntax | Complexity | Description |
| :--- | :--- | :---: | :--- |
| `get` | `get <key>` | $O(1)$ | Fetch string value by key |
| `set` | `set <key> <val>` | $O(1)$ | Insert or overwrite string key |
| `del` | `del <key>` | $O(1)$ / $O(M)$ | Delete key ($O(1)$ string, $O(M)$ sorted set) |
| `keys` | `keys` | $O(N)$ | List all keys in database |
| `zadd` | `zadd <zset> <score> <member>` | $O(\log M)$ | Insert or update member score in sorted set |
| `zrem` | `zrem <zset> <member>` | $O(\log M)$ | Remove member from sorted set |
| `zscore` | `zscore <zset> <member>` | $O(1)$ | Query member score |
| `zquery` | `zquery <zset> <score> <member> <offset> <limit>` | $O\left(\log M + K\right)$ | Seek `(score, member)` lower bound, skip `offset` ranks, return up to $\lceil \text{limit}/2 \rceil$ `(member, score)` pairs |

## Build & Run

```text
# Build server, CLI client, and benchmark binary
make

# Start server on port 2525
./server

# Interact via CLI client (in another terminal)
./client set engine ReactorKV
./client get engine
./client zadd scores 1500 alice
./client zadd scores 1850 bob
./client zadd scores 1720 charlie
./client zscore scores bob
./client zquery scores 1500 "" 1 4     # Skip rank 0 (alice), return next 2 pairs
./client keys
./client zrem scores alice
./client del engine

# Run throughput & tail-latency benchmark
./bench

# Run functional & adversarial stress test suites
python3 tests/test.py
python3 tests/stress_test.py

```

## Benchmarks & Verification

Measured on Linux (Fedora, AMD Ryzen 7 AI 350, `-O3 -march=native -DNDEBUG`) over loopback (`127.0.0.1`) with `TCP_NODELAY`:

### Single-Client Round-Trip Latency (`C=1, P=1`, 100k ops)

| Command | Throughput | p50 Latency | p95 Latency | p99 Latency |
| :--- | ---: | ---: | ---: | ---: |
| `set` | 160,605 ops/s | 5.85 µs | 8.43 µs | 12.08 µs |
| `get` | 139,887 ops/s | 6.81 µs | 10.19 µs | 12.60 µs |
| `zadd` | 135,071 ops/s | 7.02 µs | 10.32 µs | 14.69 µs |
| `zquery` | 153,946 ops/s | 6.07 µs | 9.37 µs | 12.09 µs |

### Pipelined & Concurrent Throughput (`P=64`)

| Command | Clients | Pipeline | Total Ops | Throughput |
| :--- | :---: | :---: | ---: | ---: |
| `set` | 1 | 64 | 500,000 | 2,035,180 ops/s |
| `get` | 1 | 64 | 500,000 | 2,270,237 ops/s |
| `set` | 32 | 64 | 500,000 | 8,149,482 ops/s |
| `get` | 32 | 64 | 500,000 | 8,894,310 ops/s |
| `zadd` | 32 | 64 | 300,000 | 3,475,871 ops/s |

### Correctness, Stress & Memory Verification

- **Functional Suite (`tests/test.py`):** Passed **119,055 operations** in `0.92s` (`129,900 ops/s`), confirming full heap reclamation (`7.40 MB` $\rightarrow$ `7.28 MB` RSS after 20k-node sorted-set deletion).
- **Stress & Memory Footprint (`tests/stress_test.py`):** Passed **712,123 adversarial operations** in `14.65s` (malformed/oversized frames, trickle TCP fragmentation, 15k score-tie clusters, incremental rehash churn, and 32 concurrent clients) with **58.21 MB RSS** at 200,000 live `ZNode`/hash entries (**59.59 MB** overall peak).
