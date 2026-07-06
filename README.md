# ML Network Intrusion Detection System

A machine learning-based intrusion detection system that detects and classifies network traffic as normal or malicious in real time. The project uses a Random Forest model for attack detection and features a Flask-based dashboard to visualize detected threats as they occur.

The system integrates live packet capture, real-time prediction, and an interactive web interface, providing an end-to-end demonstration of an ML-powered network intrusion detection workflow, and the screenshots below are from an actual VirtualBox lab run, not a mockup.

![Dashboard mid-attack](screenshots/02-dashboard-live-attack.png)

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Dataset](#dataset)
- [Model](#model)
- [Results](#results)
- [Attack Detection Walkthrough](#attack-detection-walkthrough)
- [Project Structure](#project-structure)
- [Setup & Installation](#setup--installation)
- [How Detection Works](#how-detection-works)
- [Honest Limitations](#honest-limitations)
- [Future Improvements](#future-improvements)
- [Tech Stack](#tech-stack)
- [License](#license)

---

## Overview

**Sentinel** is a lightweight intrusion detection system built around a Random Forest classifier trained on network connection data. It's deployed as a Flask web application with a monitoring dashboard, and was tested against real attack traffic generated from a Kali Linux VM on an isolated VirtualBox host-only network — the screenshots in this README are from that test run.

The project covers the full pipeline a real IDS needs:

- **Data preprocessing** — cleaning and encoding raw connection records
- **Model training & evaluation** — comparing the classifier on a held-out validation split
- **Model persistence** — saving the trained model and its preprocessing artifacts for reuse
- **Live feature extraction** — translating raw packets captured from the wire into the feature format the model expects
- **Real-time serving** — a Flask dashboard that classifies connections as they arrive

## Architecture

```
 ┌────────────────┐        packets over          ┌──────────────────────────┐
 │  Kali Linux VM │  ───  host-only network  ───▶ │   Windows Host Machine   │
 │ (attacker)     │      192.168.56.0/24          │                          │
 │                │                               │  ┌────────────────────┐  │
 │ hping3 / nmap  │                               │  │  Scapy Sniffer     │  │
 │ ping           │                               │  │  (packet capture)   │  │
 └────────────────┘                               │  └─────────┬──────────┘  │
                                                    │            │             │
                                                    │            ▼             │
                                                    │  ┌────────────────────┐  │
                                                    │  │ Feature Extractor  │  │
                                                    │  │ (packet → 40 feats)│  │
                                                    │  └─────────┬──────────┘  │
                                                    │            │             │
                                                    │            ▼             │
                                                    │  ┌────────────────────┐  │
                                                    │  │  Random Forest      │  │
                                                    │  │  (rf_model.pkl)     │  │
                                                    │  └─────────┬──────────┘  │
                                                    │            │             │
                                                    │            ▼             │
                                                    │  ┌────────────────────┐  │
                                                    │  │  Flask Dashboard    │  │
                                                    │  │  (live verdicts)    │  │
                                                    │  └────────────────────┘  │
                                                    └──────────────────────────┘
```

The VM and host communicate over a **VirtualBox Host-Only network** — an isolated sandbox that never touches the real internet or home network, so attack traffic stays fully contained.

![VirtualBox Host-Only network configuration](screenshots/06-virtualbox-hostonly-config.png)

## Dataset

The model is trained on a network connection dataset in the **NSL-KDD** format — an improved, de-duplicated version of the classic KDD Cup 1999 dataset that is widely used as an intrusion detection benchmark. Each row represents a single network connection described by 41 features (protocol, service, byte counts, connection-rate statistics, etc.) with a label of `normal` or an attack category.

For this project the labels were collapsed into a **binary classification problem**: `normal` vs. `attack`.

| Split | Rows | Normal | Attack |
|---|---|---|---|
| Training | 25,192 | 13,449 | 11,743 |

## Model

Three approaches were considered — Decision Tree, Logistic Regression, and Random Forest. **Random Forest** was selected for deployment because it:

- Requires no feature scaling, which matters when live-captured features are noisier than clean benchmark data
- Handles a mix of categorical and numeric features natively
- Is robust to the small number of approximated features used in the live pipeline (see [Honest Limitations](#honest-limitations))

The trained model, its label encoders, and the exact feature-column order are all serialized with `joblib` so the live pipeline reproduces training-time preprocessing exactly — there is no train/serve mismatch.

## Results

Evaluated on a held-out 30% validation split (stratified, `random_state=42`):

| Metric | Score |
|---|---|
| Accuracy | 99.68% |
| Precision (attack) | 1.00 |
| Recall (attack) | 0.99 |
| F1-score (attack) | 1.00 |

```
Confusion Matrix           Predicted
                     Normal    Attack
Actual   Normal       4031        4
         Attack         20     3503
```

This accuracy is high because NSL-KDD is a clean, well-separated benchmark dataset — it reflects how well the model learned the patterns in this dataset, not a guarantee of equivalent performance against sophisticated real-world adversarial traffic.

## Attack Detection Walkthrough

The dashboard starts idle, watching for traffic from the attacker VM:

![Dashboard idle, waiting for traffic](screenshots/01-dashboard-idle.png)

A simple `ping` from Kali reaches the dashboard and is correctly classified as normal traffic:

![Kali ping test](screenshots/05-kali-ping-test.png)
![Dashboard showing ping traffic classified as normal](screenshots/03-dashboard-ping-traffic.png)

A SYN-flood-style port probe launched from Kali (`hping3`) is a different story — 200 rapid SYN packets across incrementing ports is exactly the connection pattern the model was trained to recognize as a probing attack:

![Kali running hping3 attack](screenshots/04-kali-hping3-attack.png)

The dashboard reacts instantly — the feed floods red, and the live counters confirm **200 out of 200** attack packets correctly flagged:

![Dashboard flagging live attack traffic](screenshots/02-dashboard-live-attack.png)

## Project Structure

```
ml-intrusion-detection-live-demo/
├── data/
│   ├── Train_data.csv          # labeled training data
│   └── Test_data.csv           # unlabeled data used for the replay demo
├── models/
│   ├── rf_model.pkl            # trained Random Forest
│   ├── encoders.pkl            # fitted label encoders (categorical features)
│   └── feature_columns.pkl     # exact feature order the model expects
├── screenshots/                # dashboard & lab screenshots used in this README
├── templates/
│   └── index.html              # live dashboard UI
├── train_model.py              # preprocessing + training + evaluation
├── feature_logic.py             # packet → feature-vector translation logic
├── app.py                      # Flask app + live packet sniffer
├── replay_demo.py               # CLI fallback demo (no live capture needed)
├── requirements.txt
└── SETUP.md
```

## Setup & Installation

### Requirements
- Python 3.10+
- Windows host + a Kali Linux VM in VirtualBox (to reproduce the packet-capture test), on a **Host-Only** network
- [Npcap](https://npcap.com) installed (required for live packet capture on Windows)

### Install

```bash
git clone https://github.com/<your-username>/ml-intrusion-detection-live-demo.git
cd ml-intrusion-detection-live-demo
python -m venv venv
venv\Scripts\activate        # Windows
pip install -r requirements.txt
```

### Train the model

```bash
python train_model.py
```

### Run the live dashboard

Open PowerShell **as Administrator** (packet capture requires elevated privileges):

```bash
python app.py
```

Visit `http://127.0.0.1:5000`. From the Kali VM, generate some traffic:

```bash
ping <host-only-ip>
sudo hping3 -S -p ++1 <host-only-ip> -i u10000 -c 200
```

### No VM available? Run the replay demo instead

```bash
python replay_demo.py
```

Streams real connection records from the test set through the trained model and prints live NORMAL/ATTACK verdicts in the terminal — a quick way to see the model working without setting up a VM lab.

## How Detection Works

The model expects 40 connection-level features. Live network packets don't naturally contain all of them — several NSL-KDD features are statistical aggregates computed over 2-second and 100-connection windows in the original dataset. The live pipeline honestly separates what it can and cannot derive from the wire:

**Derived directly from live traffic:**
- Protocol, destination service (mapped from port), TCP flag pattern
- Packet size (`src_bytes`)
- Connection count and same-service rate within a rolling 2-second window — the signal that actually spikes during a scan

**Fixed to neutral defaults** (documented, not hidden):
- A handful of deeper session-level features (e.g. host-login flags, file-creation counts) that require full session context unavailable from raw packets alone

This is what lets the system detect the traffic pattern of a real port scan — a burst of `S0`-flagged connections across many ports drives the same features NSL-KDD associates with probing attacks — without overstating what a live packet capture can honestly reconstruct.

## Honest Limitations

- The high validation accuracy reflects performance on the NSL-KDD benchmark, not a guarantee against real-world adversarial or novel attack traffic.
- Some of the model's 40 input features are approximated defaults in the live pipeline rather than fully reconstructed from packets, for the reasons above.
- This is a supervised classifier trained on known attack patterns — it is not designed to detect genuinely novel (zero-day) attack types, which would require an unsupervised or anomaly-based approach.
- This was built and tested in a controlled lab (isolated VirtualBox host-only network), not a production deployment.

## Future Improvements

- Add an unsupervised anomaly-detection layer (e.g. Isolation Forest) alongside the supervised model to move toward zero-day detection
- Reconstruct a larger share of the 40 features directly from packet timing/session data rather than defaults
- Add persistent logging of verdicts to a lightweight database for historical analysis
- Package the live sniffer as a cross-platform service instead of a Windows-specific script

## Tech Stack

`Python` · `scikit-learn` · `pandas` · `NumPy` · `Flask` · `Scapy` · `joblib`

**Lab environment:** VirtualBox · Kali Linux · Windows host · Npcap

## License

MIT License — see [LICENSE](LICENSE) for details.