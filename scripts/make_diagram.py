"""Generate docs/architecture.png with matplotlib."""

import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(BASE, "docs", "architecture.png")


def box(ax, x, y, w, h, title, lines, color):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02",
                                facecolor=color, edgecolor="#1f2937",
                                linewidth=1.2))
    ax.text(x + w / 2, y + h - 0.22, title, ha="center", va="top",
            fontsize=11, fontweight="bold", color="#111827")
    ax.text(x + w / 2, y + h - 0.52, "\n".join(lines), ha="center",
            va="top", fontsize=9, color="#374151")


def arrow(ax, x1, y1, x2, y2, label=""):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2),
                                 arrowstyle="->", mutation_scale=14,
                                 linewidth=1.4, color="#1f2937"))
    if label:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 0.12, label, ha="center",
                fontsize=8.5, color="#4b5563")


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    fig, ax = plt.subplots(figsize=(12, 5.2))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 5.2)
    ax.axis("off")
    ax.set_title("Wireshark Packet Analysis Lab — pipeline",
                 fontsize=14, fontweight="bold", pad=12)

    box(ax, 0.2, 2.6, 2.3, 1.9, "Lab traffic generation",
        ["scapy (scripts/", "generate_pcaps.py)", "6 scenarios:",
         "normal, port scan,", "SYN flood, DNS tunnel,", "exfil, suspicious TLS"],
        "#dbeafe")
    box(ax, 3.1, 2.6, 2.0, 1.9, "Real .pcap files",
        ["pcaps/*.pcap", "837 packets total", "libpcap format —",
         "opens in Wireshark"],
        "#fef3c7")
    box(ax, 5.7, 2.6, 2.2, 1.9, "Analyzer",
        ["src/analyzer.py", "flow extraction", "protocol breakdown",
         "top talkers, DNS stats", "6 detection rules",
         "TLS ClientHello parse"],
        "#dcfce7")
    box(ax, 8.5, 3.3, 3.2, 1.2, "Streamlit dashboard (app.py)",
        ["protocol charts, alerts,", "per-PCAP findings"],
        "#ede9fe")
    box(ax, 8.5, 1.7, 3.2, 1.2, "Wireshark / tshark",
        ["display filters +", "tshark commands per finding"],
        "#fce7f3")
    box(ax, 8.5, 0.1, 3.2, 1.2, "CLI (cli.py)",
        ["text / JSON findings report", "exit 0 / 1 / 2 by severity"],
        "#ffedd5")

    arrow(ax, 2.5, 3.55, 3.1, 3.55)
    arrow(ax, 5.1, 3.55, 5.7, 3.55)
    arrow(ax, 7.9, 3.9, 8.5, 3.9)
    arrow(ax, 7.9, 3.55, 8.5, 2.3)
    arrow(ax, 7.9, 3.2, 8.5, 0.7)

    ax.text(4.0, 2.25, "All traffic is lab-generated with scapy — synthetic hosts,\n"
            "IPs and domains; no production data.",
            ha="center", fontsize=9.5, style="italic", color="#4b5563")
    ax.text(6, 0.0, "", ha="center")
    fig.tight_layout()
    fig.savefig(OUT, dpi=150, bbox_inches="tight")
    print("saved", OUT)


if __name__ == "__main__":
    main()
