# HoneyLite+ — Research Evidence Gallery

## DEV01 — Enhanced File Integrity Monitoring

Historical controlled experiment, December 10, 2026. Source: project report, Chapter 5, pp. 12–16.

![Figure 4, p. 12: three successful controlled file operations; initial and final directory digests match.](screenshots/dev01_client_integrity.png)

Figure 4, p. 12: three successful controlled file operations; initial and final directory digests match.

![Figure 5, p. 13: two distinct live events (creation and modification), before deletion.](screenshots/dev01_live_integrity.png)

Figure 5, p. 13: two distinct live events (creation and modification), before deletion.

## DEV02 — Automatic File Event Persistence and Recovery

Historical controlled experiment, December 10, 2026.

![Figure 6, p. 14: three live file events; last operation deletion.](screenshots/dev02_live_persistence.png)

Figure 6, p. 14: three live file events; last operation deletion.

![Figure 7, p. 15: three successful operations in the persistence scenario.](screenshots/dev02_client_persistence.png)

Figure 7, p. 15: three successful operations in the persistence scenario.

![Figure 8, p. 15: three historical records recovered after reopening; current session counter zero.](screenshots/dev02_recovered_history.png)

Figure 8, p. 15: three historical records recovered after reopening; current session counter zero.

Recovery of 3/3 selected records is scenario-specific; physical power loss and full OS restart were not tested in this report. SHA-256 checks integrity, not malware classification.

## Reference study

AlQahtan et al., Sensors 2025, 25, 5207. https://doi.org/10.3390/s25165207

## Dashboard Gallery — December 23, 2026

Original user-supplied screenshots; some cropped to exclude surrounding desktop.

### Live Soc
![Live monitoring; IDS connected; 80 historical alerts; no new session alerts.](screenshots/01_live_soc.webp)
Live monitoring; IDS connected; 80 historical alerts; no new session alerts.

### Real Evaluation
![75 archived normal cases; zero observed false positives; callback comparison 4/6 versus 6/6.](screenshots/02_real_evaluation.webp)
75 archived normal cases; zero observed false positives; callback comparison 4/6 versus 6/6.

### Synthetic Matrix
![300 synthetic evaluator cases, not live detection accuracy.](screenshots/03_synthetic_matrix.webp)
300 synthetic evaluator cases, not live detection accuracy.

### Synthetic Metrics
![Synthetic evaluator metrics only.](screenshots/04_synthetic_metrics.webp)
Synthetic evaluator metrics only.

### Correlation
![Archived correlation cohort and research limitations.](screenshots/05_correlation.webp)
Archived correlation cohort and research limitations.

### Resources
![Windows 11 host-wide resource snapshot, not application-only consumption.](screenshots/06_resources.webp)
Windows 11 host-wide resource snapshot, not application-only consumption.

### Exploratory GUI idle benchmarks
![CPU](charts/CPU.svg)
![Working set](charts/RAM.svg)
![Private memory](charts/Private_Memory.svg)
Single repetition; not a formal full-system benchmark.
