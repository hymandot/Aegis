# Reproducible benchmarks

`make benchmark` builds the optimized gateway and strict C++20 simulator. It runs the headless scenario using 100 devices, 80 rounds, and seed 20261. Run `PYTHONPATH=python python3 -m aegis benchmark --output results.json` after building to persist the JSON report. Use `make evaluate` to repeat the independent labeled analytics run for 100 devices, 100 rounds, and seed 20262.

The scenario establishes an upstream baseline, switches off a local TCP relay while the receiver stays available to the test process, and verifies that the gateway reports a WAN failure. Five sensors stop sending for 19 rounds, and the local gateway is killed and restarted while disconnected. After local telemetry, automation, and analytics checks, the scenario reconnects the relay and checks every acknowledged receipt against the receiver and against the original sample, including order and duplicate IDs. No network namespace manipulation or elevated network privileges are needed. The WAN run uses explicit plaintext loopback mode. Separate mTLS tests exercise certificate requirements, role isolation, and authenticated MQTT and uplink traffic.

Throughput divides committed MQTT acknowledgments by the time spent publishing each round. It excludes setup, fault orchestration, evaluation, and waits between rounds. Client latency runs from a publish call through `PUBACK`, including a new MQTT login when needed. Percentiles use the nearest-rank method, with the median for p50. Sync time runs from reconnecting the relay until the edge reports an empty outbox. Linux `/proc` provides process high-water RSS. The edge figure is the larger peak across both gateway processes before and after the kill. The Python figure includes simulator coordination, measurements, and in-process analytics. Peak RSS is per process and is not a fleet memory capacity estimate.

The independent anomaly run supplies labeled synthetic spikes and vibration drift. It measures sample-level classification and device-level early warnings before round 60. These measurements describe the generator's dataset and do not estimate real-world sensor accuracy.

## Observed run on 1 December 2026

The release build ran on Linux x86-64 with an Intel Core i5-2410M, four logical CPUs, and Python 3.13.5. The host had about 7.7 GiB of RAM. A 4 GiB per-process address-space limit was inherited by the benchmark and its child processes. The measured gateway peak was 13.53 MiB RSS, the receiver peak was 10.96 MiB RSS, and the Python harness with analytics peaked at 52.62 MiB RSS.

| Phase | MQTT acknowledgments | Acknowledgments per active second | p95 publish-to-ack | p99 publish-to-ack |
| --- | ---: | ---: | ---: | ---: |
| WAN connected | 2,000 | 3,153 | 8.36 ms | 16.01 ms |
| WAN disconnected | 2,905 | 2,448 | 15.05 ms | 23.49 ms |
| WAN restored | 3,000 | 2,839 | 12.14 ms | 15.26 ms |

The 2.63-second partition included the forced edge process restart. All 1,455 rows pending at the kill reopened intact. By reconnection the edge had 2,905 queued records, which drained in 1.67 seconds. The receiver matched all 7,905 acknowledged records with zero duplicate IDs. Five simulated device failures intentionally withheld 95 readings. Local analytics covered all 4,905 readings available before reconnect, and the local rule produced 87 alerts.

The independent 10,000-reading dataset produced 290 true positives, 15 false negatives, zero false positives, and 9,695 true negatives. Accuracy was 99.85%, precision 100%, recall 95.08%, and F1 97.48%. The model warned on all 10 wearing devices an average of 11.9 rounds before the configured evaluation point, with zero spurious maintenance warnings. [Raw benchmark JSON](benchmark-results.json)
