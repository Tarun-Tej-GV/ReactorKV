#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using Clock = std::chrono::steady_clock;

static int connect_server(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int flag = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(fd, (sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        exit(1);
    }
    return fd;
}

static void encode_cmd(std::vector<uint8_t> &buf, const std::vector<std::string> &args) {
    uint32_t body_len = 4;
    for (const auto &s : args) body_len += 4 + (uint32_t)s.size();
    auto push_u32 = [&](uint32_t v) {
        size_t pos = buf.size();
        buf.resize(pos + 4);
        memcpy(&buf[pos], &v, 4);
    };
    push_u32(body_len);
    push_u32((uint32_t)args.size());
    for (const auto &s : args) {
        push_u32((uint32_t)s.size());
        buf.insert(buf.end(), s.begin(), s.end());
    }
}

static void write_all(int fd, const uint8_t *p, size_t n) {
    while (n > 0) {
        ssize_t r = write(fd, p, n);
        if (r <= 0) { perror("write"); exit(1); }
        p += r;
        n -= (size_t)r;
    }
}

static void read_all(int fd, uint8_t *p, size_t n) {
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) { perror("read"); exit(1); }
        p += r;
        n -= (size_t)r;
    }
}

static void skip_responses(int fd, size_t count) {
    std::vector<uint8_t> scratch(65536);
    for (size_t i = 0; i < count; ++i) {
        uint32_t len = 0;
        read_all(fd, (uint8_t *)&len, 4);
        if (scratch.size() < len) scratch.resize(len);
        read_all(fd, scratch.data(), len);
    }
}

static void bench_rtt(const char *label, int port, int n,
                      const std::vector<std::vector<std::string>> &cmds) {
    int fd = connect_server(port);
    std::vector<std::vector<uint8_t>> encoded(cmds.size());
    for (size_t i = 0; i < cmds.size(); ++i) encode_cmd(encoded[i], cmds[i]);

    // warmup
    for (int i = 0; i < 2000; ++i) {
        const auto &pkt = encoded[i % encoded.size()];
        write_all(fd, pkt.data(), pkt.size());
        skip_responses(fd, 1);
    }

    std::vector<double> lat_us;
    lat_us.reserve(n);
    auto t0 = Clock::now();
    for (int i = 0; i < n; ++i) {
        const auto &pkt = encoded[i % encoded.size()];
        auto s = Clock::now();
        write_all(fd, pkt.data(), pkt.size());
        skip_responses(fd, 1);
        auto e = Clock::now();
        lat_us.push_back(std::chrono::duration<double, std::micro>(e - s).count());
    }
    auto t1 = Clock::now();
    close(fd);

    double sec = std::chrono::duration<double>(t1 - t0).count();
    std::sort(lat_us.begin(), lat_us.end());
    printf("%-18s | %10.0f ops/s | p50: %6.2f us | p95: %6.2f us | p99: %6.2f us\n",
           label, n / sec,
           lat_us[(size_t)(n * 0.50)],
           lat_us[(size_t)(n * 0.95)],
           lat_us[(size_t)(n * 0.99)]);
}

static void bench_pipeline(const char *label, int port, int clients, int total_ops, int pipe_depth,
                           const std::vector<std::vector<std::string>> &cmds) {
    int ops_per_client = total_ops / clients;
    auto t0 = Clock::now();
    std::vector<std::thread> workers;
    for (int c = 0; c < clients; ++c) {
        workers.emplace_back([&, c]() {
            int fd = connect_server(port);
            std::vector<uint8_t> batch;
            for (int i = 0; i < ops_per_client; i += pipe_depth) {
                int k = std::min(pipe_depth, ops_per_client - i);
                batch.clear();
                for (int j = 0; j < k; ++j) {
                    encode_cmd(batch, cmds[(c * ops_per_client + i + j) % cmds.size()]);
                }
                write_all(fd, batch.data(), batch.size());
                skip_responses(fd, (size_t)k);
            }
            close(fd);
        });
    }
    for (auto &t : workers) t.join();
    auto t1 = Clock::now();
    double sec = std::chrono::duration<double>(t1 - t0).count();
    printf("%-18s | %10.0f ops/s | (%d clients, pipeline=%d, %d ops)\n",
           label, total_ops / sec, clients, pipe_depth, total_ops);
}

int main() {
    int port = 2525;
    std::vector<std::vector<std::string>> set_cmds, get_cmds, zadd_cmds, zquery_cmds;
    for (int i = 0; i < 10000; ++i) {
        std::string k = "key:" + std::to_string(i);
        std::string m = "member:" + std::to_string(i);
        set_cmds.push_back({"set", k, "value_payload_32_bytes_padding!!"});
        get_cmds.push_back({"get", k});
        zadd_cmds.push_back({"zadd", "bench_zset", std::to_string(i * 1.5), m});
        zquery_cmds.push_back({"zquery", "bench_zset", std::to_string(i * 1.5), "", "0", "10"});
    }

    printf("=== Single-Client RTT Latency (P=1, 100k ops) ===\n");
    bench_rtt("SET (P=1)",    port, 100000, set_cmds);
    bench_rtt("GET (P=1)",    port, 100000, get_cmds);
    bench_rtt("ZADD (P=1)",   port, 100000, zadd_cmds);
    bench_rtt("ZQUERY (P=1)", port, 100000, zquery_cmds);

    printf("\n=== Pipelined & Concurrent Throughput ===\n");
    bench_pipeline("SET (C=1, P=64)",   port, 1,  500000, 64, set_cmds);
    bench_pipeline("GET (C=1, P=64)",   port, 1,  500000, 64, get_cmds);
    bench_pipeline("SET (C=32, P=64)",  port, 32, 500000, 64, set_cmds);
    bench_pipeline("GET (C=32, P=64)",  port, 32, 500000, 64, get_cmds);
    bench_pipeline("ZADD (C=32, P=64)", port, 32, 300000, 64, zadd_cmds);
    return 0;
}
