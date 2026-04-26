import os
import requests
import time
from scapy.all import sniff, IP, TCP, UDP

active_network_flows = {}

def process_packet(packet):
    global active_network_flows
    
    if packet.haslayer(IP):
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        packet_size = len(packet)
        current_timestamp = time.time()
        
        protocol_number = 0
        if packet.haslayer(TCP):
            protocol_number = 1
        elif packet.haslayer(UDP):
            protocol_number = 2
            
        flow_id = f"{source_ip}-{destination_ip}-{protocol_number}"
        
        if flow_id not in active_network_flows:
            active_network_flows[flow_id] = {
                'total_bytes': 0, 
                'total_packets': 0, 
                'start_time': current_timestamp, 
                'source_ip': source_ip, 
                'protocol': protocol_number
            }
            
        active_network_flows[flow_id]['total_bytes'] += packet_size
        active_network_flows[flow_id]['total_packets'] += 1
        
        flow_duration = current_timestamp - active_network_flows[flow_id]['start_time']
        
    
       # TRIGGER CONDITION: for 1 full second to capture the TRUE size of the flood
        if flow_duration >= 1.0:
            api_payload = {
                "orig_bytes": active_network_flows[flow_id]['total_bytes'],
                "orig_pkts": active_network_flows[flow_id]['total_packets'],
                "duration": flow_duration,
                "protocol": active_network_flows[flow_id]['protocol']
            }
            
            try:
                response = requests.post("http://127.0.0.1:5000/predict", json=api_payload, timeout=2)
                ai_decision = response.json()
                
                if ai_decision.get("verdict") == "MALICIOUS":
                    print(f"THREAT DETECTED! Executing permanent IP ban for {source_ip}")
                    os.system(f"iptables -A FORWARD -s {source_ip} -j DROP")
                else:
                    print(f"Flow verified safe from {source_ip} (Analyzed {active_network_flows[flow_id]['total_packets']} packets)")
                    
            except Exception as error_message:
                print(f"API CONNECTION FAILED: {error_message}")
            
            del active_network_flows[flow_id]

def launch_sniffer():
    print("Intrusion Prevention System (IPS) Armed. Monitoring s1-eth1...")
    sniff(iface="s1-eth1", filter="ip", prn=process_packet, store=0)

if __name__ == '__main__':
    launch_sniffer()