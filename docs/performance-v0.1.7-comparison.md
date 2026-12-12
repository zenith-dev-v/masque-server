# Linux comparison with v0.1.7

Results use **v0.1.7 / candidate** order. The 240 runs cover 27
workloads. Each workload used four paired rounds except H2 mixed
traffic, which used 16. The starting version alternated by round.
Deltas compare medians before display rounding. The client, server
and echo target shared a four-vCPU AMD x86-64 VM running Linux 7.0.0.
Traffic stayed within disposable network namespaces.
The measurements describe this VM, including its scheduling noise. They
do not establish an external-path gain or a release acceptance result.

## Findings

- Default H3 and H2 CONNECT-IP throughput moved by less than 0.5% at
  both sizes. The H3 dispatcher now builds the outgoing datagram once.
  A buffer identity test verifies reuse. Process CPU and RSS show no
  consistent overall savings in these runs.
- H3 Tokio now keeps the event loop running when TUN writes would
  block. An unwritten suffix can be dropped. The CONNECT-IP measurements
  used regular echo traffic and did not force TUN backpressure.
- H2 UDP retains at most 256 staging entries after draining a DATA chunk.
  Tests cover small capsules that trigger storage release. The benchmarks
  used 64 and 1200 byte payloads and do not measure retained memory after
  a burst of tiny capsules.
- H2 concurrency P99 rose from 5.28 to 6.32 ms over three seconds, then
  fell from 6.10 to 5.95 ms in the longer repeat. H3 mixed GSO P99 also
  changed direction on repeat. Neither short run is a stable estimate.
- H2 mixed traffic deserves further testing. Median TCP throughput fell
  3.3%, with the candidate faster in eight of 16 pairs. Median UDP P99
  rose from 521 to 572 µs, with the candidate slower in ten pairs.
  The median of per-pair percentage changes was +0.13% for throughput
  and +15.7% for P99. Matched rounds varied widely and shared a client
  CPU. These data do not isolate a cause for the tail latency change.
- Across all CONNECT-IP runs every request received a reply. H2 UDP
  had a small response shortfall at 1200 bytes in both versions. For
  H3 TCP, enabling QUIC GSO on this path made a much larger difference
  than switching builds. External paths need separate validation.

## Method

- Reference revision `2f40123`, candidate production code `04b3301`
  on `d9e503a`. The base and v0.1.7 had identical server sources.
  Both servers used Rust 1.97.1, the same lockfile, the
  `x86_64-unknown-linux-gnu` target, release fat LTO and one codegen unit.
  All samples shared one candidate benchmark client.
- The CONNECT-IP script exercised IPv4 UDP echo inside real TUN packets,
  using 128 outstanding requests and two seconds per size. TUN offload and
  io_uring were confirmed in the H3 logs except when deliberately disabled.
  The IP cases used normal OS scheduling and a TUN MTU of 1280. The
  two-shard case changed only the shard count and used one connection.
  With io_uring, a dedicated dispatcher forwards return packets to the
  owning shard even in the single-shard case. H2 used DATAGRAM capsules.
- Other cases used the network benchmark with two vCPUs for the server,
  one for the client and one for the targets. H3 used BBRv2, GRO and one
  shard unless specified. Loopback MTU was 65536 and the QUIC
  maximum datagram size was 1350 bytes. Both GSO flags defaulted off.
  UDP ran two seconds per size with a window of 128, 100 idle probes
  and direct echo controls.
  Local TCP used three 128 MiB downloads per sample and direct controls.
- Load cases used 64-byte UDP, three seconds and 128 outstanding requests
  per connection on H3 or per stream on H2. The counts denote connections
  × streams per connection. H3 mixed used a shared TCP and UDP connection
  for two seconds unless specified. UDP was offered at 3000 packets/s.
  A seven-second H2 load repeat and a six-second H3 mixed repeat with
  QUIC GSO were added after variation in the short samples.
- The extra H2 mixed trial used one TCP and one UDP connection to a
  common listener. A 3 GiB download started 150 ms after launching a
  three-second UDP load. The overlap is partial. Compare versions within
  this topology only. A temporary wrapper reused the existing clients.
- The delayed TCP check used one 8 MiB request and a 75 ms netem delay
  each way on the proxy port, with a 25,000 packet queue. No delay was
  added to the target leg. TCP download rates exclude time to first body byte.
  End-to-end request times are reported separately below.
- Server CPU and peak RSS came from wait4. CPU per million replies divides
  whole-case process CPU by completed proxy echoes before taking medians.
  It includes setup and drain. The relative mix of payload sizes can vary.
  P99 values under load are histogram bucket upper bounds. The benchmark
  did not record client CPU or measure connection churn.
- The suite used `scripts/connect-ip-bench.sh` and
  `scripts/network-bench.sh` with the candidate clients. These short
  comparisons do not satisfy the longer paired release protocol in
  [Performance](performance.md#reporting-results).

## CONNECT-IP and CONNECT-UDP

| Workload | 64 B kpps | Δ | 1200 B Gbit/s | Δ | CPU s/M replies | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| H3 IP | 440.4 / 438.4 | -0.4% | 1.697 / 1.690 | -0.4% | 4.705 / 4.717 | 16.0 / 16.1 |
| H3 IP, two shards | 441.2 / 441.0 | 0.0% | 1.688 / 1.696 | +0.5% | 4.701 / 4.731 | 16.0 / 15.9 |
| H2 IP | 311.9 / 311.2 | -0.2% | 2.330 / 2.335 | +0.2% | 4.080 / 4.082 | 16.0 / 16.1 |
| H3 IP, Tokio | 80.1 / 81.2 | +1.4% | 0.717 / 0.723 | +0.8% | 16.915 / 16.668 | 16.1 / 16.1 |
| H3 IP, TUN offload off | 462.6 / 458.3 | -0.9% | 1.737 / 1.704 | -1.9% | 4.494 / 4.529 | 16.1 / 16.0 |
| H3 IP, QUIC GSO | 450.0 / 450.3 | +0.1% | 2.366 / 2.323 | -1.8% | 4.354 / 4.365 | 16.0 / 16.0 |
| H3 UDP | 362.5 / 355.8 | -1.8% | 1.516 / 1.513 | -0.1% | 3.858 / 3.910 | 30.4 / 30.5 |
| H3 UDP, migrated | 361.8 / 361.1 | -0.2% | 1.512 / 1.525 | +0.8% | 3.872 / 3.864 | 30.3 / 30.4 |
| H3 UDP, target GSO | 365.3 / 364.9 | -0.1% | 1.928 / 1.925 | -0.1% | 3.554 / 3.570 | 30.3 / 30.2 |
| H3 UDP, QUIC GSO | 368.5 / 368.3 | 0.0% | 1.935 / 1.936 | 0.0% | 3.532 / 3.535 | 30.3 / 30.3 |
| H3 UDP, both GSOs | 368.9 / 371.1 | +0.6% | 2.523 / 2.563 | +1.6% | 3.185 / 3.156 | 30.3 / 30.1 |
| H2 UDP | 255.9 / 254.7 | -0.5% | 1.642 / 1.654 | +0.8% | 5.271 / 5.274 | 28.3 / 28.5 |
| H2 UDP, target GSO | 256.1 / 256.8 | +0.3% | 1.104 / 1.115 | +0.9% | 5.914 / 5.872 | 28.4 / 28.4 |

| Workload | 64 B Gbit/s | 1200 B kpps | Direct 64 B kpps | Direct 1200 B kpps |
| --- | ---: | ---: | ---: | ---: |
| H3 IP | 0.225 / 0.224 | 176.7 / 176.0 | – | – |
| H3 IP, two shards | 0.226 / 0.226 | 175.8 / 176.7 | – | – |
| H2 IP | 0.160 / 0.159 | 242.7 / 243.2 | – | – |
| H3 IP, Tokio | 0.041 / 0.042 | 74.7 / 75.3 | – | – |
| H3 IP, TUN offload off | 0.237 / 0.235 | 181.0 / 177.5 | – | – |
| H3 IP, QUIC GSO | 0.230 / 0.231 | 246.5 / 241.9 | – | – |
| H3 UDP | 0.186 / 0.182 | 157.9 / 157.6 | 431.4 / 432.7 | 409.6 / 412.3 |
| H3 UDP, migrated | 0.185 / 0.185 | 157.5 / 158.8 | 431.9 / 431.6 | 410.5 / 411.7 |
| H3 UDP, target GSO | 0.187 / 0.187 | 200.8 / 200.5 | 431.8 / 433.0 | 410.4 / 411.5 |
| H3 UDP, QUIC GSO | 0.189 / 0.189 | 201.6 / 201.6 | 431.9 / 432.6 | 409.6 / 412.7 |
| H3 UDP, both GSOs | 0.189 / 0.190 | 262.8 / 266.9 | 432.7 / 432.8 | 413.0 / 411.0 |
| H2 UDP | 0.131 / 0.130 | 171.0 / 172.3 | 433.2 / 434.1 | 410.9 / 410.7 |
| H2 UDP, target GSO | 0.131 / 0.131 | 115.0 / 116.1 | 435.1 / 434.5 | 412.6 / 411.2 |

| Workload | 64 B loaded P99 µs | 1200 B loaded P99 µs | Idle P99 µs | 64 B shortfall % | 1200 B shortfall % |
| --- | ---: | ---: | ---: | ---: | ---: |
| H3 IP | 382 / 386 | 864 / 858 | – | 0.0000 / 0.0000 | 0.0000 / 0.0000 |
| H3 IP, two shards | 385 / 383 | 884 / 878 | – | 0.0000 / 0.0000 | 0.0000 / 0.0000 |
| H2 IP | 522 / 524 | 876 / 866 | – | 0.0000 / 0.0000 | 0.0000 / 0.0000 |
| H3 IP, Tokio | 1740 / 1752 | 1876 / 1844 | – | 0.0000 / 0.0000 | 0.0000 / 0.0000 |
| H3 IP, TUN offload off | 366 / 370 | 840 / 870 | – | 0.0000 / 0.0000 | 0.0000 / 0.0000 |
| H3 IP, QUIC GSO | 377 / 380 | 620 / 664 | – | 0.0000 / 0.0000 | 0.0000 / 0.0000 |
| H3 UDP | 473 / 479 | 948 / 920 | 47.3 / 49.2 | 0.0000 / 0.0000 | 0.0000 / 0.0000 |
| H3 UDP, migrated | 467 / 468 | 886 / 890 | 44.4 / 45.0 | 0.0000 / 0.0000 | 0.0000 / 0.0000 |
| H3 UDP, target GSO | 463 / 464 | 740 / 744 | 46.5 / 48.2 | 0.0000 / 0.0000 | 0.0000 / 0.0000 |
| H3 UDP, QUIC GSO | 460 / 460 | 752 / 748 | 44.6 / 47.5 | 0.0000 / 0.0000 | 0.0000 / 0.0000 |
| H3 UDP, both GSOs | 460 / 456 | 592 / 572 | 47.2 / 46.3 | 0.0000 / 0.0000 | 0.0000 / 0.0000 |
| H2 UDP | – | – | 57.0 / 57.2 | 0.0000 / 0.0000 | 0.0191 / 0.0205 |
| H2 UDP, target GSO | – | – | 58.6 / 56.6 | 0.0000 / 0.0000 | 0.0011 / 0.0067 |

A dash indicates an unavailable or inapplicable metric. Shortfall is the
percentage of unanswered echo requests at the end of the drain period.

## UDP concurrency

| Workload | kpps | Δ | P99 µs | Setup P99 ms | CPU s/M replies | Shortfall % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| H3 1 × 1 | 365.9 / 365.5 | -0.1% | 463 / 463 | 0.82 / 0.77 | 2.756 / 2.754 | 0.0000 / 0.0000 |
| H3 8 × 2 | 359.9 / 357.3 | -0.7% | 5392 / 5488 | 3.01 / 2.97 | 2.809 / 2.830 | 0.0000 / 0.0000 |
| H3 8 × 2, two shards | 405.1 / 405.8 | +0.2% | 2712 / 2664 | 3.06 / 3.20 | 4.886 / 4.879 | 0.0000 / 0.0000 |
| H2 8 × 2 | 400.9 / 397.9 | -0.7% | 5280 / 6320 | – | 4.858 / 4.814 | 0.0000 / 0.0000 |
| H2 8 × 2, 7 s | 394.3 / 395.0 | +0.2% | 6096 / 5952 | – | 4.885 / 4.900 | 0.0000 / 0.0000 |

## TCP and mixed traffic

| Workload | TCP Mbit/s | Δ | Direct Mbit/s | CPU s/GiB | UDP P99 µs | UDP shortfall % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| H3 TCP | 3115.3 / 3102.8 | -0.4% | 35558 / 34942 | 3.041 / 3.050 | – | – |
| H3 TCP, QUIC GSO | 8130.7 / 8191.8 | +0.8% | 36699 / 36939 | 1.275 / 1.267 | – | – |
| H2 TCP | 9914.9 / 10002.5 | +0.9% | 35723 / 36715 | 0.605 / 0.608 | – | – |
| H3 mixed | 2984.2 / 2961.4 | -0.8% | – | – | 1396 / 1384 | 0.0000 / 0.0000 |
| H3 mixed, QUIC GSO | 4910.0 / 5582.0 | +13.7% | – | – | 309 / 414 | 0.0000 / 0.0000 |
| H3 mixed, QUIC GSO, 6 s | 4569.6 / 4703.0 | +2.9% | – | – | 281 / 272 | 0.0000 / 0.0000 |
| H2 mixed, separate connections | 9353.8 / 9046.6 | -3.3% | – | – | 521 / 572 | 0.0000 / 0.0000 |
| H3 TCP, 150 ms | 49.3 / 49.6 | +0.6% | – | – | – | – |
| H2 TCP, 150 ms | 3.5 / 3.7 | +5.0% | – | – | – | – |

| TCP | Transport setup ms | 150 ms path request ms |
| --- | ---: | ---: |
| H3 TCP | 0.66 / 0.72 | – |
| H3 TCP, QUIC GSO | 0.68 / 0.73 | – |
| H2 TCP | 3.05 / 3.19 | – |
| H3 TCP, 150 ms | 302.57 / 302.35 | 1513.3 / 1505.1 |
| H2 TCP, 150 ms | 453.31 / 453.79 | 19294.9 / 18466.1 |

### H2 mixed traffic by round

The first four rounds triggered a further 12 paired rounds under the
same settings. All 16 contribute to the summary.

| Round | First version | TCP Mbit/s | UDP P99 µs |
| ---: | --- | ---: | ---: |
| 1 | v0.1.7 | 8962.4 / 10203.9 | 436 / 2416 |
| 2 | candidate | 9415.5 / 8766.0 | 500 / 480 |
| 3 | v0.1.7 | 9292.1 / 8852.7 | 450 / 366 |
| 4 | candidate | 9419.0 / 8861.5 | 980 / 560 |
| 5 | v0.1.7 | 10198.3 / 9113.7 | 576 / 2288 |
| 6 | candidate | 9104.5 / 9100.4 | 502 / 988 |
| 7 | v0.1.7 | 8902.7 / 10133.2 | 476 / 494 |
| 8 | candidate | 8663.0 / 8737.0 | 500 / 584 |
| 9 | v0.1.7 | 8938.2 / 8965.5 | 604 / 540 |
| 10 | candidate | 9683.5 / 8971.8 | 450 / 516 |
| 11 | v0.1.7 | 10054.5 / 8992.8 | 1712 / 430 |
| 12 | candidate | 9824.4 / 10010.0 | 1976 / 2432 |
| 13 | v0.1.7 | 9974.2 / 8989.8 | 1368 / 420 |
| 14 | candidate | 9111.1 / 9743.1 | 472 / 2208 |
| 15 | v0.1.7 | 10037.9 / 10150.1 | 768 / 984 |
| 16 | candidate | 8998.7 / 10140.1 | 540 / 2320 |

## Variability

Each pair in these tables gives the minimum and maximum for one version.

| Workload | Reference 64 B kpps | Candidate 64 B kpps | Reference 1200 B Mbit/s | Candidate 1200 B Mbit/s |
| --- | ---: | ---: | ---: | ---: |
| H3 IP | 435.34 / 442.83 | 435.82 / 450.14 | 1680.41 / 1704.14 | 1649.93 / 1715.27 |
| H3 IP, two shards | 434.49 / 445.70 | 430.86 / 444.05 | 1663.70 / 1698.88 | 1663.30 / 1699.87 |
| H2 IP | 309.29 / 313.05 | 308.94 / 312.52 | 2309.34 / 2344.72 | 2322.98 / 2351.52 |
| H3 IP, Tokio | 78.50 / 80.67 | 79.18 / 82.87 | 704.28 / 720.47 | 706.97 / 733.90 |
| H3 IP, TUN offload off | 462.25 / 466.49 | 452.33 / 469.01 | 1733.24 / 1742.94 | 1652.02 / 1744.82 |
| H3 IP, QUIC GSO | 442.52 / 455.62 | 445.65 / 454.62 | 2302.61 / 2373.62 | 2315.69 / 2385.56 |
| H3 UDP | 346.62 / 366.16 | 335.60 / 368.03 | 1478.05 / 1546.20 | 1500.83 / 1541.45 |
| H3 UDP, migrated | 357.07 / 367.57 | 356.04 / 364.69 | 1494.73 / 1535.24 | 1509.29 / 1542.75 |
| H3 UDP, target GSO | 362.07 / 367.54 | 358.94 / 366.61 | 1922.96 / 1941.36 | 1881.34 / 1944.77 |
| H3 UDP, QUIC GSO | 364.12 / 369.42 | 361.06 / 370.59 | 1933.39 / 1936.81 | 1865.69 / 1957.88 |
| H3 UDP, both GSOs | 362.43 / 370.38 | 362.27 / 372.33 | 2499.15 / 2558.41 | 2471.04 / 2588.43 |
| H2 UDP | 254.59 / 256.83 | 252.85 / 255.78 | 1618.32 / 1656.52 | 1635.64 / 1663.37 |
| H2 UDP, target GSO | 254.50 / 256.75 | 255.35 / 257.81 | 1086.94 / 1165.33 | 1110.52 / 1117.06 |

| Workload | Lowest / highest reference Mbit/s | Lowest / highest candidate Mbit/s | Lowest / highest reference P99 µs | Lowest / highest candidate P99 µs |
| --- | ---: | ---: | ---: | ---: |
| H3 1 × 1 | – | – | 462.0 / 468.0 | 460.0 / 466.0 |
| H3 8 × 2 | – | – | 5376.0 / 5472.0 | 5376.0 / 5760.0 |
| H3 8 × 2, two shards | – | – | 2608.0 / 3072.0 | 2608.0 / 3232.0 |
| H2 8 × 2 | – | – | 5216.0 / 6848.0 | 5216.0 / 7136.0 |
| H2 8 × 2, 7 s | – | – | 5664.0 / 6368.0 | 5472.0 / 6720.0 |
| H3 TCP | 2653.6 / 3160.9 | 3037.7 / 3133.7 | – | – |
| H3 TCP, QUIC GSO | 7753.9 / 8363.5 | 7132.6 / 8292.1 | – | – |
| H2 TCP | 9102.8 / 11565.1 | 9170.6 / 10592.2 | – | – |
| H3 mixed | 2977.5 / 2991.4 | 2917.4 / 2999.4 | 1360.0 / 1528.0 | 1376.0 / 1504.0 |
| H3 mixed, QUIC GSO | 4647.2 / 6725.4 | 4386.8 / 6468.0 | 268.0 / 486.0 | 255.0 / 692.0 |
| H3 mixed, QUIC GSO, 6 s | 4440.5 / 4650.1 | 4589.8 / 4751.7 | 248.0 / 294.0 | 258.0 / 322.0 |
| H2 mixed, separate connections | 8663.0 / 10198.3 | 8737.0 / 10203.9 | 436.0 / 1976.0 | 366.0 / 2432.0 |
| H3 TCP, 150 ms | 48.9 / 50.0 | 48.7 / 49.8 | – | – |
| H2 TCP, 150 ms | 3.4 / 6.3 | 3.4 / 5.1 | – | – |
