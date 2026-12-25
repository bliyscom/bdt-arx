"""Generate publication-grade vector PDF + PNG figures for the BDT-ARX paper."""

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
    labels = [
        "AES-256\n(scalar CT)",
        "BDT-ARX\nGF256 (C99)",
        "BDT-ARX\nGF256 (Rust)",
        "BDT-ARX-Fast\n(k=4, R=4)",
        "ChaCha20\n(scalar)",
        "BDT-ARX-20\n(v0.2 4-way)",
        "BDT-ARX-16\n(v0.2 4-way)",
        "ChaCha8\n(scalar)",
        "ChaCha20\n(OpenSSL)",
        "AES-256-GCM\n(AES-NI)",
    ]
    vals = [0.81, 1.11, 1.16, 498.08, 510.89, 871.97, 1148.76, 1255.82, 2089.5, 4278.5]
    colors = [
        "#8d99ae", "#457b9d", "#457b9d", "#2a9d8f", "#8d99ae",
        "#1f5aa6", "#1f5aa6", "#8d99ae", "#b5bcc4", "#b5bcc4",
    ]

    fig, ax = plt.subplots(figsize=(9.6, 3.8))
    x = np.arange(len(labels))
    bars = ax.bar(x, vals, color=colors, edgecolor="black", lw=0.6)
    ax.set_yscale("log")
    ax.set_ylim(0.3, 16000)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=7.6)
    ax.set_ylabel("Throughput (MB/s, log scale)")
    ax.set_title("BDT-ARX Throughput Progression vs. Scalar & OpenSSL Baselines (Same Machine)")
    ax.grid(axis="y", linestyle=":", alpha=0.55)

    for b, v in zip(bars, vals):
        txt = f"{v:,.0f}" if v >= 100 else f"{v:.2f}"
        ax.text(b.get_x() + b.get_width() / 2, v * 1.18, txt,
                ha="center", va="bottom", fontsize=7.2, fontweight="bold" if v in (871.97, 1148.76) else "normal")

    plt.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig1_throughput.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(OUT_DIR, "fig1_throughput.png"), dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig2_attacks_and_xdp() -> None:
    fig, axes = plt.subplots(1, 2, figsize=(9.6, 3.6))

    # Panel A: Empirical attack max bias across rounds for BDT-ARX v0.2
    rounds = [8, 12, 16, 20]
    diff_bias = [0.5000, 0.2064, 0.0067, 0.0049]
    rk_bias = [0.0093, 0.0073, 0.0066, 0.0067]
    lin_corr = [0.0148, 0.0166, 0.0149, 0.0143]

    ax = axes[0]
    ax.plot(rounds, diff_bias, "-o", lw=2, color="#c1121f", label="Differential max|P-0.5| (100K)")
    ax.plot(rounds, lin_corr, "-s", lw=2, color="#e07a5f", label="Linear max|corr| (50K)")
    ax.plot(rounds, rk_bias, "-^", lw=2, color="#1f5aa6", label="Related-Key max|P-0.5| (50K)")
    ax.axhline(0.02, color="#555", linestyle="--", lw=1.0, label="Sampling-noise threshold")
    ax.set_xticks(rounds)
    ax.set_xlabel("Rounds (R)")
    ax.set_ylabel("Maximum Observed Bias / Correlation")
    ax.set_title("(A) BDT-ARX v0.2 Empirical Attack Decay")
    ax.set_yscale("log")
    ax.set_ylim(0.003, 0.9)
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    ax.legend(fontsize=7.3, frameon=True, loc="upper right")

    # Panel B: Greedy Lipmaa-Moriai xdp+ differential trail weight
    rs = [1, 2, 4, 6, 8, 10, 12, 16, 20]
    w_lsb = [1, 4, 22, 76, 267, 631, 996, 1755, 2518]
    w_msb = [0, 2, 18, 65, 234, 577, 949, 1688, 2452]

    ax2 = axes[1]
    ax2.plot(rs, w_lsb, "-o", lw=2, color="#1f5aa6", label="LSB single-bit trail (greedy xdp+)")
    ax2.plot(rs, w_msb, "-s", lw=2, color="#2a9d8f", label="MSB single-bit trail (greedy xdp+)")
    ax2.axhline(256, color="#c1121f", linestyle="--", lw=1.2, label="256-bit security threshold")
    ax2.set_xlabel("Rounds (R)")
    ax2.set_ylabel("Characteristic Weight (-log2 P)")
    ax2.set_title("(B) Lipmaa-Moriai xdp+ Characteristic Growth")
    ax2.grid(axis="y", linestyle=":", alpha=0.5)
    ax2.legend(fontsize=7.5, frameon=True, loc="upper left")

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
    pvals = [0.9299, 0.9979, 0.8745, 0.2026, 0.9718, 0.9938, 0.5566, 0.9841, 0.8760]

    fig, ax = plt.subplots(figsize=(9.2, 3.2))
    x = np.arange(len(tests))
    bars = ax.bar(x, pvals, color="#2a9d8f", edgecolor="black", lw=0.6, width=0.62)
    ax.axhline(0.01, color="#c1121f", linestyle="--", lw=1.3, label="NIST pass threshold (p = 0.01)")
    ax.set_xticks(x)
    ax.set_xticklabels(tests, fontsize=8.0)
    ax.set_ylim(0, 1.28)
    ax.set_ylabel("p-value")
    ax.set_title("Extended NIST SP 800-22 Suite on 1,000,000 Live BDT-ARX-16 v0.2 Bits (9/9 PASS)")
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 0.99), frameon=True, fontsize=8.0)

    for b, v in zip(bars, pvals):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.025, f"{v:.3f}",
                ha="center", va="bottom", fontsize=7.6)

    plt.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig3_nist_pvalues.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(OUT_DIR, "fig3_nist_pvalues.png"), dpi=300, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    make_fig1_throughput()
    make_fig2_attacks_and_xdp()
    make_fig3_nist()
    print("Generated fig1, fig2, fig3 (PDF + PNG) in", OUT_DIR)
