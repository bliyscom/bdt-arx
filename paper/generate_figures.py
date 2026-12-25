"""Generate publication-grade vector PDF + PNG figures for the BDT-ARX v0.2 -> v0.3 paper."""

from __future__ import annotations

import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

OUT_DIR = os.path.dirname(__file__)

plt.rcParams.update({
    "font.family": "serif",
    "font.size": 9.5,
    "axes.titlesize": 10.5,
    "axes.labelsize": 9.5,
    "legend.fontsize": 8,
    "xtick.labelsize": 8.5,
    "ytick.labelsize": 8.5,
    "axes.spines.top": False,
    "axes.spines.right": False,
})


def make_fig1_throughput() -> None:
    # Unified 7-trial median [min, max] from bdt_arx_v3.rs (same binary, same session)
    labels = [
        "ChaCha20\n(CTR 1MiB)",
        "ChaCha20\n(reg)",
        "BDT-16 v0.3\n(CTR 1MiB)",
        "BDT-12 v0.3\n(CTR 1MiB)",
        "BDT-16 v0.3\n(4-way reg)",
        "BDT-12 v0.3\n(4-way reg)",
        "BDT-16 v0.2*\n(4-way reg)",
        "ChaCha8\n(reg)",
    ]
    meds = np.array([385.16, 521.82, 543.81, 627.07, 900.34, 1151.60, 1176.72, 1195.82])
    mins = np.array([354.62, 499.54, 511.27, 530.59, 755.17, 1010.22, 976.63, 1078.04])
    maxs = np.array([402.41, 540.81, 571.45, 659.30, 915.02, 1252.67, 1219.44, 1337.57])
    yerr = np.vstack([meds - mins, maxs - meds])
    colors = [
        "#a8b2bd", "#8d99ae", "#2a9d8f", "#2a9d8f",
        "#1f5aa6", "#1f5aa6", "#b07d62", "#8d99ae",
    ]

    fig, ax = plt.subplots(figsize=(9.6, 3.8))
    x = np.arange(len(labels))
    bars = ax.bar(x, meds, yerr=yerr, capsize=3, error_kw={"lw": 0.9, "ecolor": "#222"},
                  color=colors, edgecolor="black", lw=0.6)
    ax.set_ylim(0, 1580)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=7.9)
    ax.set_ylabel("Median Throughput (MB/s)")
    ax.set_title("Unified 7-Trial Benchmark: BDT-ARX v0.3 vs. v0.2* and Scalar ChaCha (*v0.2 has 2^240 weak keys)")
    ax.grid(axis="y", linestyle=":", alpha=0.55)

    for b, m, hi in zip(bars, meds, maxs):
        ax.text(b.get_x() + b.get_width() / 2, hi + 28, f"{m:,.0f}",
                ha="center", va="bottom", fontsize=7.6,
                fontweight="bold" if m in (543.81, 900.34, 1151.60) else "normal")

    plt.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig1_throughput.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(OUT_DIR, "fig1_throughput.png"), dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig2_attacks_and_hw() -> None:
    fig, axes = plt.subplots(1, 2, figsize=(9.6, 3.6))

    # Panel A: Strengthened 16-key attack suite on BDT-ARX v0.3 (zero weak keys!)
    rounds = [4, 6, 8, 12, 16]
    mk_diff = [0.5000, 0.5000, 0.5000, 0.0591, 0.0028]
    rk_msb = [0.5000, 0.5000, 0.5000, 0.0085, 0.0039]
    rk_can = [0.5000, 0.5000, 0.5000, 0.0255, 0.0041]
    rot = [0.1498, 0.0042, 0.0040, 0.0041, 0.0035]

    ax = axes[0]
    ax.plot(rounds, mk_diff, "-o", lw=1.9, color="#1f5aa6", label="MK-Diff (e0, 320K)")
    ax.plot(rounds, rk_can, "-D", lw=1.9, color="#c1121f", label="RK-Cancel (dK0=dw0=2^63)")
    ax.plot(rounds, rk_msb, "-^", lw=1.7, color="#e07a5f", label="RK-MSB (dK0=2^63)")
    ax.plot(rounds, rot, "-s", lw=1.6, color="#2a9d8f", label="Rotational (<<<1)")
    ax.axhline(0.006, color="#555", linestyle="--", lw=1.0, label="Noise floor (~0.006)")
    ax.set_xticks(rounds)
    ax.set_xlabel("Rounds (R)")
    ax.set_ylabel("Max Observed Bias |P - 0.5|")
    ax.set_title("(A) BDT-ARX v0.3 Attacks (16 Keys, All Clear at R=16)")
    ax.set_yscale("log")
    ax.set_ylim(0.0004, 0.9)
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    ax.legend(fontsize=6.2, frameon=True, loc="lower left", ncol=2, columnspacing=0.8)

    # Panel B: Real Yosys 0.52 Xilinx 7-series synthesis comparison (v0.2 vs v0.3_core vs v0.3_stream)
    hw_labels = ["v0.2 core\n(1,284 pins)", "v0.3 core\n(1,284 pins)", "v0.3 stream\n(135 pins)"]
    luts = [5452, 3938, 2873]
    lcs = [4529, 0, 2550]  # Note: v0.3_core LCs omitted from filtered snippet; plot LUTs & I/O cleanly!
    # Use clean grouped bars: Total LUTs vs. Wide Muxes (MUXF7 + MUXF8)
    muxes = [750 + 221, 1263 + 559, 369 + 0]
    x = np.arange(len(hw_labels))
    w = 0.34

    ax2 = axes[1]
    b1 = ax2.bar(x - w / 2, luts, width=w, color="#1f5aa6", edgecolor="black", lw=0.6, label="Total LUTs (LUT1-LUT6)")
    b2 = ax2.bar(x + w / 2, muxes, width=w, color="#2a9d8f", edgecolor="black", lw=0.6, label="Wide Muxes (MUXF7+F8)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(hw_labels, fontsize=8.0)
    ax2.set_ylabel("Xilinx 7-Series Primitives")
    ax2.set_ylim(0, 6500)
    ax2.set_title("(B) Yosys 0.52 Synthesis (0 BRAMs, 0 DSPs)")
    ax2.grid(axis="y", linestyle=":", alpha=0.5)
    ax2.legend(fontsize=7.3, frameon=True, loc="upper right")
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax2.text(bar.get_x() + bar.get_width() / 2, h + 110, f"{int(h):,}", ha="center", va="bottom", fontsize=7.3)

    plt.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig2_security_analysis.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(OUT_DIR, "fig2_security_analysis.png"), dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig3_nist() -> None:
    tests = [
        "Monobit",
        "Block Freq\n(M=128)",
        "Runs",
        "Longest Run\n(M=10000)",
        "CumSum\n(Fwd)",
        "CumSum\n(Bwd)",
        "Approx\nEntropy",
        "Serial\n(p1)",
        "Serial\n(p2)",
    ]
    p_v2 = [0.9299, 0.9979, 0.8745, 0.2026, 0.9718, 0.9938, 0.5566, 0.9841, 0.8760]
    p_v3 = [0.8415, 0.1768, 0.9586, 0.7497, 0.9959, 0.9481, 0.8470, 0.9789, 0.9585]

    fig, ax = plt.subplots(figsize=(9.4, 3.3))
    x = np.arange(len(tests))
    w = 0.36
    ax.bar(x - w / 2, p_v2, width=w, color="#b07d62", edgecolor="black", lw=0.5, label="BDT-ARX-16 v0.2 (non-weak key)")
    ax.bar(x + w / 2, p_v3, width=w, color="#2a9d8f", edgecolor="black", lw=0.5, label="BDT-ARX-16 v0.3 (zero weak keys)")
    ax.axhline(0.01, color="#c1121f", linestyle="--", lw=1.3, label="Pass threshold (p = 0.01)")
    ax.set_xticks(x)
    ax.set_xticklabels(tests, fontsize=7.9)
    ax.set_ylim(0, 1.30)
    ax.set_ylabel("p-value")
    ax.set_title("NIST SP 800-22 Subset (8 Tests / 9 p-values) on 1,000,000 Live Bits (All PASS)")
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    ax.legend(loc="upper center", ncol=3, frameon=True, fontsize=7.7, bbox_to_anchor=(0.5, 0.99))

    plt.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig3_nist_pvalues.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(OUT_DIR, "fig3_nist_pvalues.png"), dpi=300, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    make_fig1_throughput()
    make_fig2_attacks_and_hw()
    make_fig3_nist()
    print("Generated fig1, fig2, fig3 (PDF + PNG) in", OUT_DIR)
