"""Streamlit dashboard for the Wireshark Packet Analysis Lab.

Pick a lab PCAP, see protocol breakdown, top talkers, DNS stats,
TLS sessions and the analyzer's findings.
"""

import glob
import os
import sys

import pandas as pd
import streamlit as st

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from analyzer import analyze_file  # noqa: E402

BASE = os.path.dirname(os.path.abspath(__file__))
PCAP_DIR = os.path.join(BASE, "pcaps")

SEVERITY_EMOJI = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}

st.set_page_config(page_title="Wireshark Packet Analysis Lab",
                   layout="wide")
st.title("Wireshark Packet Analysis Lab")
st.caption("Real .pcap files generated in a lab with scapy — all hosts, "
           "IPs and domains are synthetic. No production traffic.")

pcaps = sorted(glob.glob(os.path.join(PCAP_DIR, "*.pcap")))
if not pcaps:
    st.error("No PCAPs found. Run `python scripts/generate_pcaps.py` first.")
    st.stop()

choice = st.selectbox("PCAP file", pcaps,
                      format_func=lambda p: os.path.basename(p))
result = analyze_file(choice)

c1, c2, c3, c4 = st.columns(4)
c1.metric("Packets", len(result.packets))
c2.metric("Duration (s)", round(result.duration, 1))
c3.metric("Flows", len(result.flows))
c4.metric("Findings", len(result.findings))

st.subheader("Findings")
if not result.findings:
    st.success("No detection rule fired — this capture looks like normal "
               "lab traffic.")
else:
    for f in sorted(result.findings,
                    key=lambda x: {"Critical": 0, "High": 1,
                                   "Medium": 2, "Low": 3}[x.severity]):
        st.markdown(f"{SEVERITY_EMOJI[f.severity]} **[{f.severity}] "
                    f"{f.rule}** — {f.title}")
        st.write(f.detail)

st.subheader("Protocol breakdown")
proto_df = pd.DataFrame(
    result.protocol_counts.most_common(),
    columns=["Protocol", "Packets"])
st.bar_chart(proto_df.set_index("Protocol"))

col_a, col_b = st.columns(2)
with col_a:
    st.subheader("Top talkers")
    talkers = pd.DataFrame(
        [{"IP": ip, "Packets": p, "Bytes": b}
         for ip, p, b in result.top_talkers])
    st.dataframe(talkers, use_container_width=True)
with col_b:
    st.subheader("DNS analysis")
    st.write(f"Total queries: **{result.dns_stats['total_queries']}**")
    st.write(f"Unique names: **{result.dns_stats['unique_names']}**")
    st.write(f"Avg label length: "
             f"**{result.dns_stats['avg_label_len']}** chars")
    st.write(f"Avg longest label: "
             f"**{result.dns_stats['avg_longest_label']}** chars")
    st.write(f"Avg name entropy: "
             f"**{result.dns_stats['avg_name_entropy']}**")
    if result.dns_stats["top_base_domains"]:
        st.write("Top base domains:")
        st.dataframe(pd.DataFrame(
            result.dns_stats["top_base_domains"],
            columns=["Base domain", "Queries"]), use_container_width=True)

if result.tls_sessions:
    st.subheader("TLS ClientHello sessions")
    st.dataframe(pd.DataFrame(
        [{"Source": s["src"], "Destination": s["dst"],
          "Version": s["version_str"], "SNI": s["sni"]}
         for s in result.tls_sessions]), use_container_width=True)

st.subheader("Flows (top 25 by packet count)")
flows = sorted(result.flows, key=lambda f: -f["packets"])[:25]
st.dataframe(pd.DataFrame(flows), use_container_width=True)

st.subheader("Wireshark")
st.write("Open the selected PCAP in Wireshark on your PC — see "
         "`docs/WIRESHARK_FILTERS.md` for the display filter for each "
         "finding above.")
