# 🛡️ ML-Powered Intrusion Prevention System (IPS)

Most consumer-grade firewalls rely on static port blocking and simple signature matching. As an engineering challenge focusing on applied Machine Learning and Network Security, I built this data pipeline to detect and mitigate zero-day volumetric attacks (like Mirai botnet UDP floods) and fragmented ICMP attacks (Ping of Death) using a custom ML model.

Instead of just looking at packet labels, this system tracks network flow *math* in real-time. It feeds live telemetry through a REST API to a custom Voting Ensemble model, allowing it to drop kernel-level IP bans on attackers while keeping legitimate devices online.

## ⚙️ How It Works (The Architecture)

The system is a distributed pipeline broken down into five core components:

1. **The Environment (Mininet):** Simulates a Software-Defined Network (SDN) representing a smart home router and vulnerable IoT devices.
2. **The Wiretap (Scapy):** A custom Python sniffer attached to the virtual router. It bypasses MTU limits by aggregating multi-packet flows over a 0.5-second capture window.
3. **The API Bridge (Flask):** Translates raw network telemetry into the exact mathematical shape required by the ML model for low-latency inference.
4. **The Brain (Scikit-Learn):** A custom Voting Ensemble (Decision Tree + Logistic Regression) trained on enterprise IoT attack datasets to recognize the volumetric shape of an attack.
5. **The Shield (iptables):** A kernel-level Linux firewall that physically drops malicious IP traffic the millisecond the AI flags it.

---

## 🚀 Setup & Installation

This project requires a Linux environment (or WSL on Windows) to manage the virtual network interfaces and kernel-level firewalls.

```bash
# 1. Install system dependencies
sudo apt update
sudo apt install mininet iptables tcpdump python3 python3-pip -y

# 2. Install Python libraries
pip3 install pandas scikit-learn scapy flask requests joblibRunning the System

# 🛡️ ML-Powered Intrusion Prevention System (IPS)

Most consumer-grade firewalls rely on static port blocking and simple signature matching. As an engineering challenge focusing on applied Machine Learning and Network Security, I built this data pipeline to detect and mitigate zero-day volumetric attacks (like Mirai botnet UDP floods) and fragmented ICMP attacks (Ping of Death) using a custom ML model.

Instead of just looking at packet labels, this system tracks network flow *math* in real-time. It feeds live telemetry through a REST API to a custom Voting Ensemble model, allowing it to drop kernel-level IP bans on attackers while keeping legitimate devices online.

## ⚙️ How It Works (The Architecture)

The system is a distributed pipeline broken down into five core components:

1. **The Environment (Mininet):** Simulates a Software-Defined Network (SDN) representing a smart home router and vulnerable IoT devices.
2. **The Wiretap (Scapy):** A custom Python sniffer attached to the virtual router. It bypasses MTU limits by aggregating multi-packet flows over a 0.5-second capture window.
3. **The API Bridge (Flask):** Translates raw network telemetry into the exact mathematical shape required by the ML model for low-latency inference.
4. **The Brain (Scikit-Learn):** A custom Voting Ensemble (Decision Tree + Logistic Regression) trained on enterprise IoT attack datasets to recognize the volumetric shape of an attack.
5. **The Shield (iptables):** A kernel-level Linux firewall that physically drops malicious IP traffic the millisecond the AI flags it.

---

## 🚀 Setup & Installation

This project requires a Linux environment (or WSL on Windows) to manage the virtual network interfaces and kernel-level firewalls.

```bash
# 1. Install system dependencies
sudo apt update
sudo apt install mininet iptables tcpdump python3 python3-pip -y

# 2. Install Python libraries
pip3 install pandas scikit-learn scapy flask requests joblib

---

## 💻 Running the Pipeline

Boot the full system by opening three separate terminals.

**Terminal 1: Start the API & AI**
```bash
# (Optional) Train the model first if you haven't generated the .pkl files yet
python3 train.py

# Boot the Flask server
python3 app.py
```

**Terminal 2: Boot the Network Simulation**
```bash
# Requires sudo to manage network interfaces
sudo python3 network.py
```
*(Leave this open to run your attacks from the `mininet>` prompt)*

**Terminal 3: Arm the Sniffer & Firewall**
```bash
# Requires sudo to listen to network traffic
sudo python3 sniffer.py
```

---

## ⚔️ Testing the Defenses

Run these commands from the `mininet>` prompt in Terminal 2 to verify the ML model's accuracy against live attacks.

### Test 1: The UDP Botnet Flood
Simulates a 100 Mbps IoT botnet attack. The AI must recognize the massive volume of UDP traffic as anomalous.
```text
h1 iperf -s -u &
h3 iperf -c 10.0.0.1 -u -b 100M
```

### Test 2: Fragmented Ping of Death
Forces massive 60,000-byte payloads through the 1,500-byte MTU limit. The AI must overcome "ICMP Bias" to catch the shattered packet flood.
```text
h3 ping -f -s 60000 h1
```

**Expected Result:** In Terminal 3, you will see the Sniffer intercept the flow, query the API, and output: 
`THREAT DETECTED! Executing permanent IP ban for 10.0.0.66`

*(To reset the firewall between tests, stop the sniffer and run `sudo iptables -F`)*