# Dynamic Host Blocking System using SDN (Ryu + Mininet)

> A Software-Defined Networking project that monitors live traffic, detects anomalous behavior (flooding), and automatically installs blocking rules on the switch—transforming a standard network into a self-defending one.

---

## Problem Statement

Traditional networks use static, manually configured firewall rules that cannot respond to threats in real time. Once an attacker begins flooding the network, a fixed-rule firewall cannot adapt without human intervention.

This project addresses that gap by building a **dynamic, self-defending network** using Software-Defined Networking (SDN). The controller monitors live traffic and automatically installs blocking rules on the switch the moment a host exceeds a safe packet threshold — no manual intervention required.

---

## Overview

Traditional network security often relies on static rules. This project implements a **Reactive SDN Firewall**. Using the Ryu controller, the system inspects every new flow. If a host exceeds a specific traffic threshold, the controller dynamically "writes a new law" into the switch's flow table to drop all subsequent traffic from that specific IP.

---

## Features

- **Dynamic Detection:** Tracks packet frequency per source IP.
- **Automated Response:** Automatically pushes OpenFlow `DROP` rules when thresholds are hit.
- **Self-Healing:** Uses `idle_timeout=30` to remove blocks automatically once the attack stops.
- **Granular Control:** Distinguishes between normal traffic and "flooding" behavior.
- **Flow Table Management:** Uses priority-based rules (`Priority 100` for blocks vs `Priority 0` for discovery).

---

## Technologies Used

| Tool | Purpose |
|------|---------|
| **Ryu Manager** | SDN Controller logic (Python-based) |
| **Mininet** | Network emulation (2 Hosts, 1 Switch) |
| **Open vSwitch (OVS)** | The programmable switch managed by Ryu |
| **OpenFlow 1.3** | The protocol connecting the Brain (Ryu) to the Body (OVS) |
| **Docker** | Containerized environment for the Ryu Controller |

---

## How It Works

### The Detection Logic

1. **Packet-In Event:** When the switch sees a packet it doesn't recognize, it encapsulates it and sends it to Ryu.
2. **Counting Window:** Ryu maintains a dictionary of packet counts. We implemented a **5-second sliding window**.
3. **Threshold Trigger:** If a single IP sends **>10 packets** within that 5-second window:
   - Ryu logs a `CRITICAL` event.
   - Ryu sends an `OFPFlowMod` message to the switch.
4. **Hardware Blocking:** The switch installs a rule: `Match: src_ip=10.0.0.2, Action: DROP`. Because this rule has a higher priority, the switch drops the traffic locally without asking the controller again.

### Network Topology

![Network Topology Diagram](./images/topology.png)
*2-host, 1-switch Mininet topology with Ryu controller running in Docker*

---

## Running the Project

### Step 1: Start the Controller (Inside Docker)

```bash
# From within your Docker container
ryu-manager /print_packets.py
```

### Step 2: Start the Topology (Host Machine)

```bash
sudo python3 remote_topo.py
```

### Step 3: Manual ARP Setup

Since our logic focuses on IP layer protection, we manually populate the ARP cache to ensure smooth testing.

> **Important:** Mininet assigns random MACs every time it starts. Always check the actual MACs before setting ARP entries:
> ```bash
> mininet> h1 ip link
> mininet> h2 ip link
> ```

Then set the ARP cache using the real MACs:

```bash
mininet> h1 arp -s 10.0.0.2 <h2's actual MAC>
mininet> h2 arp -s 10.0.0.1 <h1's actual MAC>
```

### Step 4: Simulate the Attack

**Test A (Normal):**
`h1 ping -c 2 h2` → Pings pass; Ryu logs show counts 1 and 2.

![Normal Traffic Logs](images/normal_traffic.png)
*Ryu controller logs showing packet counts during normal ping (below threshold)*

**Test B (Attack):**
`h2 ping -f -c 20 h1` → Flood ping triggers the block at the 11th packet.

![Attack Mininet pic](./images/attack_detection.png)
*Ping results in mininet CLI*

![Attack Detection Logs](./images/attack_detection_logs.png)
*Ryu controller logs showing CRITICAL event and block being triggered at packet 11*

---

## Results & Verification

### Capturing Traffic with Wireshark

> **Note:** If Wireshark is not installed, install it first on your host machine:
> ```bash
> sudo apt-get install wireshark
> ```

To visually confirm packets are being sent and blocked, run Wireshark on h1's interface from the Mininet CLI:

```bash
mininet> h1 wireshark &
```

This opens Wireshark in the context of h1. Select the `h1-eth0` interface and start capturing. Then run your ping tests — you will see:

- **During normal ping:** ICMP echo request and echo reply packets flowing in both directions.
- **During flood attack:** ICMP requests from h2 appearing initially, then stopping abruptly once the DROP rule is installed by the controller.

![Wireshark Capture — Normal Traffic](./images/wireshark_capture.png)
*Wireshark capture on h1-eth0 showing ICMP traffic during normal ping*

![Wireshark Capture — Flood Attack](./images/flood_wireshark_capture.png)
*Wireshark capture on h1-eth0 showing ICMP traffic stopping once the DROP rule is installed*

The host h2 is now blocked. If h2 again tries to send a packet, it wouldn't be able to immediately since it is blocked. This is shown here:

![Logs after block](./images/next_ping_fail.png)

After 30 seconds, the host h2 can send packets again.

### Verification via Flow Table

To verify that the controller actually "programmed" the switch, we use the `ovs-ofctl` tool:

```bash
mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1
```

**Observation:**
- **Before Attack:** Only one rule exists (Priority 0, sending to Controller).
- **During Attack:** A new rule appears: `priority=100, ipv4_src=10.0.0.2, actions=drop`.

![Flow Table After](./images/flow_table.png)
*OVS flow table output during attack with DROP rule installed*

---

## Key Code Snippets

### The Block Trigger

```python
if self.packet_counts[ip_src] > self.threshold:
    self.logger.info("Threshold exceeded! Blocking host %s", ip_src)
    self.block_host(datapath, ip_src)
    return
```

### The Flow Installation

```python
def add_flow(self, datapath, priority, match, actions, idle_timeout=30):
    inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
    mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                            match=match, instructions=inst, 
                            idle_timeout=idle_timeout)
    datapath.send_msg(mod)
```

---

## Future Scope

- **MAC Learning:** Implement auto-learning to remove the need for manual ARP commands.
- **Multi-Switch Support:** Scale the system to handle complex enterprise topologies.
- **Protocol-Specific Blocking:** Block only ICMP (pings) while allowing HTTP (web) traffic.

---

## Expected Output

### Normal Ping (Test A)
- Ryu logs show packet counts incrementing (1, 2) — below threshold
- Ping completes successfully with 0% packet loss
- Flow table remains unchanged (only Priority 0 Table-Miss rule)

### Flood Attack (Test B)
- Ryu logs show packet count hitting 11, triggering a `CRITICAL` block event
- A new flow rule appears in the table: `priority=100, ipv4_src=10.0.0.2, actions=drop`
- Subsequent packets from h2 are dropped silently at the switch without involving the controller
- After 30 seconds of inactivity, the block rule is automatically removed (`idle_timeout=30`)

---

## References

- [Ryu SDN Framework Documentation](https://ryu.readthedocs.io/en/latest/)
- [Mininet Documentation](http://mininet.org/docs/)
- [OpenFlow 1.3 Specification](https://opennetworking.org/wp-content/uploads/2014/10/openflow-spec-v1.3.0.pdf)
- [Open vSwitch Documentation](https://docs.openvswitch.org/)
- Goransson, P., & Black, C. — *Software Defined Networks: A Comprehensive Approach*. Morgan Kaufmann.
- Kurose, J. F., & Ross, K. W. — *Computer Networks: A Top-Down Approach* (8th ed.). Pearson.

---

## Conclusion

*This project successfully demonstrates the power of centralized network control. By separating the Control Plane from the Data Plane, we achieved a level of security automation that is impossible in traditional "fixed" networking.*