"""Generate publication-grade vector PDF + PNG figures for BDT-ARX v0.4 (head-to-head)."""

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
    # Unified 7-trial median [min, max] from bdt_arx_v4.rs (same binary, same session)
    labels = [
        "ChaCha20\n(CTR 1MiB)",
        "BDT-20 v0.4\n(CTR 1MiB)",
        "ChaCha20\n(reg)",
        "BDT-16 v0.4\n(CTR 1MiB)",
        "BDT-20 v0.4\n(scalar)",
        "BDT-16 v0.4\n(scalar)",
        "BDT-20 v0.4\n(4-way)",
        "BDT-16 v0.4\n(4-way)",
        "ChaCha8\n(reg)",
    ]
    meds = np.array([386.36, 474.80, 507.36, 585.74, 777.34, 961.57, 1049.88, 1278.57, 1368.42])
    mins = np.array([380.43, 408.59, 475.52, 530.42, 696.49, 889.19, 963.58, 1244.41, 1217.59])
    maxs = np.array([395.53, 561.06, 549.60, 633.87, 811.57, 1017.68, 1096.20, 1385.85, 1380.37])
    yerr = np.vstack([meds - mins, maxs - meds])
    colors = [
        "#a8b2bd", "#2a9d8f", "#8d99ae", "#2a9d8f",
        "#457b9d", "#457b9d", "#1f5aa6", "#1f5aa6", "#8d99ae",
    ]

    fig, ax = plt.subplots(figsize=(9.6, 3.8))
    x = np.arange(len(labels))
    bars = ax.bar(x, meds, yerr=yerr, capsize=3, error_kw={"lw": 0.9, "ecolor": "#222"},
                  color=colors, edgecolor="black", lw=0.6)
    ax.set_ylim(0, 1650)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=7.6)
    ax.set_ylabel("Median Throughput (MB/s)")
    ax.set_title("Unified 7-Trial Benchmark: BDT-ARX v0.4 vs. Scalar ChaCha20 & ChaCha8 (Zero Weak Keys)")
    ax.grid(axis="y", linestyle=":", alpha=0.55)

    for b, m, hi in zip(bars, meds, maxs):
        ax.text(b.get_x() + b.get_width() / 2, hi + 28, f"{m:,.0f}",
                ha="center", va="bottom", fontsize=7.4,
                fontweight="bold" if m in (585.74, 1049.88, 1278.57) else "normal")

    plt.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig1_throughput.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(OUT_DIR, "fig1_throughput.png"), dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig2_attacks_and_ecp5() -> None:
    fig, axes = plt.subplots(1, 2, figsize=(9.6, 3.7))

    # Panel A: Strengthened 16-key attacks on BDT-ARX v0.4
    rounds = [4, 6, 8, 12, 16, 20]
    mk_diff = [0.5000, 0.5000, 0.4886, 0.0268, 0.0024, 0.0029]
    rk_can = [0.5000, 0.5000, 0.4833, 0.0140, 0.0033, 0.0041]
    rk_msb = [0.5000, 0.5000, 0.4058, 0.0054, 0.0038, 0.0037]
    rot = [0.0124, 0.0043, 0.0037, 0.0042, 0.0041, 0.0046]

    ax = axes[0]
    ax.plot(rounds, mk_diff, "-o", lw=1.9, color="#1f5aa6", label="MK-Diff (e0, 320K)")
    ax.plot(rounds, rk_can, "-D", lw=1.8, color="#c1121f", label="RK-Cancel (dK0=dw0=2^63)")
    ax.plot(rounds, rk_msb, "-^", lw=1.7, color="#e07a5f", label="RK-MSB (dK0=2^63)")
    ax.plot(rounds, rot, "-s", lw=1.6, color="#2a9d8f", label="Rotational (<<<1)")
    ax.axhline(0.006, color="#555", linestyle="--", lw=1.0, label="Noise floor (~0.006)")
    ax.set_xticks(rounds)
    ax.set_xlabel("Rounds (R)")
    ax.set_ylabel("Max Observed Bias |P - 0.5|")
    ax.set_title("(A) BDT-ARX v0.4 Attacks (16 Keys, R=16/20 Clear)")
    ax.set_yscale("log")
    ax.set_ylim(0.00035, 0.9)
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    ax.legend(fontsize=6.2, frameon=True, loc="lower left", ncol=2, columnspacing=0.8)

    # Panel B: Head-to-head real Lattice ECP5-85F P&R (nextpnr-ecp5, CABGA381, speed 8, KAT-verified CI 51751375209)
    cores = ["ChaCha20\n(21 cyc/64B)", "BDT-16 v0.3\n(17 cyc/64B)", "BDT-16 v0.4\n(17 cyc/64B)", "Ascon-128\n(13 cyc/40B)"]
    fmax = [58.59, 89.33, 96.37, 219.93]
    mbps = [178.6, 336.3, 362.8, 676.7]
    x = np.arange(len(cores))
    w = 0.36

    ax2 = axes[1]
    b1 = ax2.bar(x - w / 2, mbps, width=w, color="#1f5aa6", edgecolor="black", lw=0.6, label="Core Throughput (MB/s)")
    b2 = ax2.bar(x + w / 2, fmax, width=w, color="#2a9d8f", edgecolor="black", lw=0.6, label="Placed-and-Routed Fmax (MHz)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(cores, fontsize=7.6)
    ax2.set_ylabel("MB/s  /  MHz")
    ax2.set_ylim(0, 810)
    ax2.set_title("(B) Lattice ECP5-85F P&R (nextpnr-ecp5, 0 BRAM/DSP)")
    ax2.grid(axis="y", linestyle=":", alpha=0.5)
    ax2.legend(fontsize=7.2, frameon=True, loc="upper left")
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax2.text(bar.get_x() + bar.get_width() / 2, h + 14, f"{h:.0f}", ha="center", va="bottom", fontsize=7.2)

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
    p_v3 = [0.8415, 0.1768, 0.9586, 0.7497, 0.9959, 0.9481, 0.8470, 0.9789, 0.9585]
    p_v4 = [0.2412, 0.4202, 0.7898, 0.5525, 0.1963, 0.2361, 0.2153, 0.4854, 0.7887]

    fig, ax = plt.subplots(figsize=(9.4, 3.3))
    x = np.arange(len(tests))
    w = 0.36
    ax.bar(x - w / 2, p_v3, width=w, color="#457b9d", edgecolor="black", lw=0.5, label="BDT-ARX-16 v0.3")
    ax.bar(x + w / 2, p_v4, width=w, color="#2a9d8f", edgecolor="black", lw=0.5, label="BDT-ARX-16 v0.4 (zero-mux H8)")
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
    make_fig2_attacks_and_ecp5()
    make_fig3_nist()
    print("Generated fig1, fig2, fig3 (PDF + PNG) in", OUT_DIR)
