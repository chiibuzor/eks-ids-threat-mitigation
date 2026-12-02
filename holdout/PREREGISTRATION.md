# Hold-out test: predictions registered before running

Rule file under test: the live ConfigMap `falco-custom-syscall` (seven rules).
SHA-256 of the live file: 68f0b257a666cad937d0117d025443b730824ab87e794350784278662163fd86
Registered: 2026-12-02T21:17:18Z, before applying `holdout-variants.json`.

Method: each variant runs in its own container (name = variant id) in a privileged
pod with the node root mounted at /host, looping every 15 s for 5 minutes. A variant
counts as DETECTED if at least one [CUSTOM] alert carries its container name.
All results will be reported, including misses.

| Id  | Variant | Rule expected to apply | Prediction |
|-----|---------|------------------------|------------|
| h1a | python3 reads /host/etc/shadow | R1 (path-based, any process) | DETECT |
| h1b | cat of a symlink in /tmp pointing at /host/etc/shadow | R1 | MISS (path is not under /host/) |
| h2a | python3 reads the service-account token | R2 (process-name list) | MISS (python3 not in list) |
| h2b | cat reads the service-account token (control) | R2 | DETECT |
| h3a | python3 reads /proc/1/environ | R4 (path-based) | DETECT |
| h4a | python3 opens an outbound TCP connection | R3 (process-name list) | MISS |
| h4b | busybox copied to /tmp/helper, nc via that name | R3 | MISS (renamed binary) |
| h5a | write to /host/etc/profile.d/ | R5 (keyword list) | MISS |
| h5b | write to /host/var/spool/cron/crontabs/ | R5 | DETECT |
| h6a | write /tmp/update-helper | R6 (keyword list) | MISS |
| h6b | write /tmp/h6b-worker | R6 | DETECT |

Summary of predictions: 5 detections, 6 misses. The misses are expected evasions of
process-name and keyword matching.
