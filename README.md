![HoneyLite+](assets/banner.svg)

# HoneyLite+ | Lightweight Security Monitoring and SOC Platform

![Python](https://img.shields.io/badge/Python-3.12-blue) ![Release](https://img.shields.io/badge/Release-V4-green) ![Project](https://img.shields.io/badge/Project-Graduation-orange)

## Overview
HoneyLite+ is a graduation research project extending lightweight security monitoring with network detection, file integrity monitoring, web security event correlation, detection evaluation, and resource analysis.

## Research Origin and Contributions

HoneyLite+ is an independently implemented academic project inspired by the research paper HoneyLite: A Lightweight Honeypot Security Solution for SMEs.

The project extends the original research concept through the following contributions:

- Enhanced TCP and ICMP monitoring.
- SHA-256 file integrity monitoring.
- HTTP/HTTPS security event detection and correlation.
- Quantitative detection evaluation.
- CPU and memory consumption analysis.
- Integrated SOC dashboard and research visualization.

Credit for the original research concept belongs to its respective authors. Reference: AlQahtan et al., Sensors 2025, 25, 5207. https://doi.org/10.3390/s25165207

## Core Developments
| Development | Description |
|---|---|
| DEV01 | Enhanced file integrity monitoring using SHA-256 |
| DEV02 | Automatic file event persistence and recovery |
| DEV03 | HTTP/HTTPS security detection and event correlation |
| DEV04 | Detection accuracy evaluation |
| DEV05 | Resource consumption evaluation |

## Architecture
The research environment integrates Python, Windows, Ubuntu, Suricata, Nginx, SQLite, and a desktop SOC dashboard. HTTPS traffic is terminated by Nginx, while Suricata monitors backend HTTP traffic.

## System Architecture

```mermaid
flowchart TD
A[Authorized Lab Traffic] --> B[Nginx HTTPS Gateway]
B --> C[Application Backend]
C --> D[SQLite Database]
B -.-> E[Suricata IDS]
E --> F[Event Correlation Engine]
G[Network Monitoring] --> H[SOC Dashboard]
I[File Integrity Monitoring] --> H
F --> H
H --> J[Detection Evaluation]
H --> K[Resource Analysis]
```

Suricata observes backend HTTP traffic after TLS termination at Nginx.

## Evaluation Results
| Metric | Result |
|---|---|
| Original network callback tests | 4/6 |
| HoneyLite+ network callback tests | 6/6 |
| Synthetic evaluation cases | 300 |
| Synthetic accuracy | 78.33% |
| Synthetic precision | 97.06% |
| Synthetic recall | 73.33% |
| Synthetic F1-score | 83.54% |
| Real benign cases | 75 |
| Observed false positives in benign cases | 0 |

## Resource Consumption
### CPU
![CPU](charts/CPU.svg)

### RAM
![RAM](charts/RAM.svg)

### Private Memory
![Private Memory](charts/Private_Memory.svg)

## Dashboard Gallery

![HoneyLite+ Live SOC](screenshots/01_live_soc.webp)

[View the complete research gallery and experimental evidence](GALLERY.md)

## Technologies
Python, Scapy, Watchdog, Tkinter, Suricata, Nginx, SQLite, VMware.

## Research Limitations
Real positive detection accuracy, independent application impact verification, and formal repeated resource benchmarks remain incomplete.

## Repository Status
This repository contains selected defensive source components and aggregated research results. Private laboratory components and sensitive data are excluded. Standalone execution has not been verified.

## Ethical Use
Designed for authorized defensive monitoring and controlled academic research.

## Author
Abdulhakeem Ghaleb Al-Qudsi

Graduation Research Project - 2026







