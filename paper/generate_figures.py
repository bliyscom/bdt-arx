"""Generate publication-grade vector PDF + PNG figures for the BDT-ARX paper (v0.2 revised)."""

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
    # Median [min, max] from single-binary unified_bench.rs (7 trials, same thermal session)
    labels = [
        "AES-256\n(scalar CT)",
        "ChaCha20\n(CTR 1MiB)",
        "BDT-ARX-20\n(CTR 1MiB)",
        "ChaCha20\n(reg)",
        "BDT-ARX-16\n(CTR 1MiB)",
        "BDT-ARX-16\n(v0.1 reg)",
        "BDT-ARX-20\n(v0.2 4-way)",
        "BDT-ARX-16\n(v0.2 4-way)",
        "ChaCha8\n(reg)",
    ]
    meds = np.array([0.81, 389.50, 466.11, 529.78, 588.63, 665.11, 914.30, 1143.44, 1305.08])
    mins = np.array([0.78, 364.49, 442.00, 516.05, 546.66, 632.89, 783.31, 1074.20, 1114.19])
    maxs = np.array([0.82, 392.07, 543.52, 549.30, 622.59, 681.22, 942.63, 1197.82, 1357.39])
    yerr = np.vstack([meds - mins, maxs - meds])
    colors = [
        "#8d99ae", "#a8b2bd", "#2a9d8f", "#8d99ae", "#2a9d8f",
        "#457b9d", "#1f5aa6", "#1f5aa6", "#8d99ae",
    ]

    fig, ax = plt.subplots(figsize=(9.6, 3.8))
    x = np.arange(len(labels))
    bars = ax.bar(x, meds, yerr=yerr, capsize=3, error_kw={"lw": 0.9, "ecolor": "#222"},
                  color=colors, edgecolor="black", lw=0.6)
    ax.set_yscale("log")
    ax.set_ylim(0.3, 4000)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=7.8)
    ax.set_ylabel("Median Throughput (MB/s, log scale)")
    ax.set_title("Unified Single-Binary Pure Rust Benchmark (7 Trials, Median with Min-Max Range)")
    ax.grid(axis="y", linestyle=":", alpha=0.55)

    for b, m, hi in zip(bars, meds, maxs):
        txt = f"{m:,.0f}" if m >= 100 else f"{m:.2f}"
        ax.text(b.get_x() + b.get_width() / 2, hi * 1.18, txt,
                ha="center", va="bottom", fontsize=7.4,
                fontweight="bold" if m in (914.30, 1143.44, 588.63) else "normal")

    plt.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig1_throughput.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(OUT_DIR, "fig1_throughput.png"), dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig2_attacks_and_xdp() -> None:
    fig, axes = plt.subplots(1, 2, figsize=(9.6, 3.6))

    # Panel A: Strengthened multi-key empirical attack suite (16 random 256-bit keys)
    rounds = [8, 12, 16, 20]
    mk_diff = [0.2690, 0.0187, 0.0027, 0.0033]
    rk_msb = [0.2746, 0.0114, 0.0039, 0.0051]
    rk_can = [0.3968, 0.0310, 0.0047, 0.0040]
    rot = [0.0042, 0.0040, 0.0049, 0.0051]

    ax = axes[0]
    ax.plot(rounds, rk_can, "-D", lw=2, color="#c1121f", label="RK-Cancel (dK0=dw0=2^63, 160K)")
    ax.plot(rounds, rk_msb, "-^", lw=1.8, color="#e07a5f", label="RK-MSB (dK0=2^63, 160K)")
    ax.plot(rounds, mk_diff, "-o", lw=1.8, color="#1f5aa6", label="MK-Diff (e0, 16 keys, 320K)")
    ax.plot(rounds, rot, "-s", lw=1.6, color="#2a9d8f", label="Rotational (<<<1, 160K)")
    ax.axhline(0.006, color="#555", linestyle="--", lw=1.0, label="Sampling noise floor (~0.006)")
    ax.set_xticks(rounds)
    ax.set_xlabel("Rounds (R)")
    ax.set_ylabel("Max Observed Bias |P - 0.5|")
    ax.set_title("(A) Multi-Key Attack Decay (16 Random Keys)")
    ax.set_yscale("log")
    ax.set_ylim(0.0018, 0.75)
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    ax.legend(fontsize=6.9, frameon=True, loc="upper right")

    # Panel B: Greedy Lipmaa-Moriai xdp+ differential trail weight (64-bit, generic key)
    rs = [1, 2, 4, 6, 8, 10, 12, 16, 20]
    w_lsb = [1, 4, 22, 76, 267, 631, 996, 1755, 2518]
    w_msb = [0, 2, 18, 65, 234, 577, 949, 1688, 2452]

    ax2 = axes[1]
    ax2.plot(rs, w_lsb, "-o", lw=2, color="#1f5aa6", label="LSB single-bit trail (greedy xdp+)")
    ax2.plot(rs, w_msb, "-s", lw=2, color="#2a9d8f", label="MSB single-bit trail (greedy xdp+)")
    ax2.axhline(256, color="#c1121f", linestyle="--", lw=1.2, label="256-bit security threshold")
    ax2.set_xlabel("Rounds (R)")
    ax2.set_ylabel("Characteristic Weight (-log2 P)")
    ax2.set_title("(B) Greedy 64-bit xdp+ (Non-Weak Key Only)")
    ax2.grid(axis="y", linestyle=":", alpha=0.5)
    ax2.legend(fontsize=7.3, frameon=True, loc="upper left")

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
    ax.set_title("NIST SP 800-22 Subset (8 Tests / 9 p-values) on 1,000,000 Live BDT-ARX-16 v0.2 Bits")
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
