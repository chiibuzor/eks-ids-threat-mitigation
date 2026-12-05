# Executable-drop attack, repeated trials (5 Dec 2026)

Manifest: `attacks/binary-implant-attack.yaml`. Three rounds, each on a fresh pod, 40-second window, uncapped Falco logs (`--tail=-1`).
Alerts counted: "Executable payload dropped" with `pod=binary-implant-attack`.

| Round | Start (UTC) | Alerts |
|---|---|---|
| 1 | 2026-12-05T18:59:59Z | 8 |
| 2 | 2026-12-05T19:01:20Z | 8 |
| 3 | 2026-12-05T19:02:39Z | 8 |

Detected in 3 of 3 rounds. Repeatability only; not a measure of robustness.
