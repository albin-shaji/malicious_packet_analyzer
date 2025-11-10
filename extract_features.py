# extract_features.py (Improved)
from scapy.all import rdpcap
import pandas as pd
from collections import defaultdict

def extract_features(pcap_file):
    print(f"Reading packets from {pcap_file}...")
    packets = rdpcap(pcap_file)
    flows = defaultdict(lambda: {
        "pkt_count": 0,
        "byte_count": 0,
        "src_ip": "",
        "dst_ip": "",
        "protocol": ""
    })

    for pkt in packets:
        if 'IP' in pkt:
            src = pkt['IP'].src
            dst = pkt['IP'].dst
            proto = pkt['IP'].proto
            length = len(pkt)
            flow_id = f"{src}-{dst}-{proto}"

            flows[flow_id]["pkt_count"] += 1
            flows[flow_id]["byte_count"] += length
            flows[flow_id]["src_ip"] = src
            flows[flow_id]["dst_ip"] = dst
            flows[flow_id]["protocol"] = proto

    df = pd.DataFrame(flows.values())

    # Add average packet size
    df["avg_pkt_size"] = df["byte_count"] / df["pkt_count"].replace(0, 1)

    print(f"Extracted {len(df)} flows.")
    return df

if __name__ == "__main__":
    pcap = "sample.pcap"
    df = extract_features(pcap)
    df.to_csv("features.csv", index=False)
    print("✅ Saved features to features.csv")
