# Detached release verification latency

On Linux x86-64, Intel Core Ultra 7 258V, Rust 1.97.1, 28 December 2026. Each cell is median / p95 latency in microseconds for 60 successful checks. Lower is faster.

The [harness](benches/verify.rs) signs outside the timer. Each method sees the same bytes, keys and signatures. It checks acceptance and rejects changed inputs before sampling. Six warmups per method precede ten cycles of all six execution orders. Each run has 2,700 observations across three sets, five sizes and three methods.

- Cached policy reuses a ReleasePolicy.
- Import each time constructs that policy for each call.
- Direct cached uses the underlying providers with cached keys and manual framing. This measures a valid-input baseline. An application still owns its policy and error handling.

## Default scheduling

| Set | Payload bytes | Cached policy | Import each time | Direct cached |
|---|---:|---:|---:|---:|
| ML-DSA-44 | 0 | 217.3 / 3550.7 | 311.6 / 2818.0 | 217.1 / 1207.3 |
| ML-DSA-44 | 64 | 239.6 / 1438.6 | 352.5 / 2089.3 | 243.8 / 1982.4 |
| ML-DSA-44 | 1024 | 236.8 / 339.3 | 344.2 / 1895.8 | 238.5 / 566.1 |
| ML-DSA-44 | 4096 | 237.6 / 1869.6 | 334.8 / 1725.0 | 240.3 / 1481.6 |
| ML-DSA-44 | 65536 | 665.1 / 2936.4 | 800.8 / 2374.9 | 698.5 / 3145.8 |
| ML-DSA-65 | 0 | 250.3 / 570.6 | 410.6 / 1955.2 | 257.8 / 1597.2 |
| ML-DSA-65 | 64 | 244.4 / 1199.4 | 404.4 / 2058.0 | 247.4 / 1665.7 |
| ML-DSA-65 | 1024 | 269.0 / 524.0 | 436.4 / 1400.3 | 271.5 / 1291.7 |
| ML-DSA-65 | 4096 | 281.8 / 321.9 | 442.6 / 852.7 | 286.1 / 422.7 |
| ML-DSA-65 | 65536 | 720.5 / 1907.4 | 897.5 / 3136.9 | 707.4 / 1643.6 |
| ML-DSA-87 | 0 | 290.1 / 3584.6 | 542.3 / 5109.7 | 290.4 / 3586.0 |
| ML-DSA-87 | 64 | 298.4 / 1463.9 | 585.3 / 2453.8 | 301.6 / 1842.0 |
| ML-DSA-87 | 1024 | 295.0 / 388.3 | 542.1 / 2162.7 | 302.0 / 449.9 |
| ML-DSA-87 | 4096 | 317.4 / 1970.9 | 566.6 / 2199.1 | 317.0 / 1397.8 |
| ML-DSA-87 | 65536 | 737.1 / 1936.0 | 1038.1 / 1975.4 | 784.4 / 1992.9 |

## Repeat pinned to logical CPU 2

| Set | Payload bytes | Cached policy | Import each time | Direct cached |
|---|---:|---:|---:|---:|
| ML-DSA-44 | 0 | 329.3 / 565.6 | 502.8 / 910.2 | 329.3 / 604.1 |
| ML-DSA-44 | 64 | 320.4 / 691.9 | 485.1 / 1721.3 | 322.6 / 745.5 |
| ML-DSA-44 | 1024 | 346.5 / 1983.8 | 534.3 / 2026.7 | 347.3 / 1416.2 |
| ML-DSA-44 | 4096 | 383.3 / 816.9 | 606.6 / 2080.7 | 380.2 / 729.4 |
| ML-DSA-44 | 65536 | 1153.2 / 2661.6 | 1466.3 / 3000.0 | 1583.2 / 3636.9 |
| ML-DSA-65 | 0 | 303.3 / 1922.4 | 514.7 / 1879.5 | 300.8 / 1927.4 |
| ML-DSA-65 | 64 | 330.4 / 1973.6 | 561.3 / 2180.1 | 317.4 / 1900.6 |
| ML-DSA-65 | 1024 | 410.8 / 1930.6 | 697.7 / 2360.6 | 386.3 / 2029.8 |
| ML-DSA-65 | 4096 | 439.1 / 2121.8 | 719.4 / 2385.4 | 422.2 / 1959.3 |
| ML-DSA-65 | 65536 | 1311.9 / 2987.3 | 2145.9 / 3307.9 | 1772.5 / 3340.2 |
| ML-DSA-87 | 0 | 402.7 / 2031.0 | 914.0 / 2613.6 | 408.2 / 2018.7 |
| ML-DSA-87 | 64 | 382.9 / 1939.3 | 1272.8 / 3038.2 | 394.3 / 1705.3 |
| ML-DSA-87 | 1024 | 460.2 / 2096.9 | 898.6 / 2901.9 | 470.7 / 1768.8 |
| ML-DSA-87 | 4096 | 474.6 / 2078.4 | 935.3 / 2707.8 | 491.2 / 2156.4 |
| ML-DSA-87 | 65536 | 1994.3 / 3585.0 | 2701.0 / 3993.0 | 1792.5 / 3214.5 |

## Interpretation

At 4,096 bytes for ML-DSA-65, reusing the policy reduced median time compared with importing on every call in both runs. Direct cached verification was faster in the pinned repeat. The long tails and between-run shifts limit comparisons. These measurements say little about other CPUs, network latency, concurrent throughput or malformed traffic.

Reproduce with the commands in [Testing](TESTING.md). Retain the CSV to inspect individual observations.

## Process memory

On the same Linux x86-64 toolchain, three separate optimized runs of each example on 30 December 2026 IST recorded the following peak resident set sizes.

| Example | Run 1 (KiB) | Run 2 (KiB) | Run 3 (KiB) |
| --- | ---: | ---: | ---: |
| Raw message | 4196 | 4360 | 4404 |
| Dual release | 3552 | 3656 | 3568 |

These observations used the original 0.1.0 preview build. The example and library sources were unchanged for the documentation revision. Each observation includes process startup, fixture parsing, both decisions and console output. This is whole-process memory. It cannot isolate bytes allocated per verification. To repeat on Linux, run `cargo build --locked --release --examples`, then measure each binary separately three times with GNU `/usr/bin/time -f %M target/release/examples/raw` and `/usr/bin/time -f %M target/release/examples/release`. Host and allocator differences affect resident memory.
