"""
Generate 8 publication-grade vector PDF (+ PNG preview) figures for the
25+ page IACR ToSC manuscript of BDT-ARX (v0.4).

Figures:
  fig1_cube_hamiltonian   - Vector 2x2x2 cube topology: v0.2 decoupled vs v0.3 vs v0.4 Hamiltonian 8-cycle
  fig2_round_datapath     - Vector block diagram of one BDT-ARX v0.4 round (2-op XOR-key ARX + dual rots + pi)
  fig3_fpga_streaming     - Vector microarchitecture diagram of bdt_arx_v4_stream (135 pins, 0 BRAM/DSP)
  fig4_software_bench     - Unified 7-trial Rust benchmark (min-max error bars, reg + 1 MiB CTR)
  fig5_attack_comparison  - 3-panel 16-key empirical attack decay (v0.2 vs v0.3 vs v0.4)
  fig6_milp_bounds        - Exact HiGHS MILP differential & linear bounds (v0.2/v0.3/v0.4 + sub-additive)
  fig7_nist_suite         - NIST SP 800-22 subset (8 tests / 9 p-values) across v0.2, v0.3, v0.4
  fig8_fpga_headtohead    - 2-panel: Xilinx 7-series LUT/MUX reduction + Lattice ECP5-85F P&R head-to-head
"""

from __future__ import annotations

import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Circle
import numpy as np

OUT_DIR = os.path.dirname(__file__)

plt.rcParams.update({
    "font.family": "serif",
    "font.size": 9.2,
    "axes.titlesize": 10.2,
    "axes.labelsize": 9.2,
    "legend.fontsize": 7.6,
    "xtick.labelsize": 8.2,
    "ytick.labelsize": 8.2,
    "axes.spines.top": False,
    "axes.spines.right": False,
})

BLUE = "#1f5aa6"
TEAL = "#2a9d8f"
RED = "#c1121f"
ORANGE = "#d97706"
SLATE = "#475569"
LIGHT_BLUE = "#e8f0fa"
LIGHT_TEAL = "#e6f4f1"
LIGHT_RED = "#fde8e8"
LIGHT_GRAY = "#f1f5f9"


def _save(fig, name: str) -> None:
    fig.savefig(os.path.join(OUT_DIR, f"{name}.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(OUT_DIR, f"{name}.png"), dpi=220, bbox_inches="tight")
    plt.close(fig)


def make_fig1_cube_hamiltonian() -> None:
    fig, axes = plt.subplots(1, 3, figsize=(10.2, 3.6))
    # 2D isometric projection of the 8 corners of a 2x2x2 cube
    pts = {
        0: (0.0, 0.0), 1: (1.0, 0.0), 2: (0.0, 1.0), 3: (1.0, 1.0),
        4: (0.45, 0.35), 5: (1.45, 0.35), 6: (0.45, 1.35), 7: (1.45, 1.35),
    }
    edges = [
        (0,1),(1,3),(3,2),(2,0),
        (4,5),(5,7),(7,6),(6,4),
        (0,4),(1,5),(2,6),(3,7),
    ]

    def draw_cube(ax, title: str, cycle_edges: list[tuple[int, int]], color: str, half_shade: bool = False):
        ax.set_xlim(-0.28, 1.73)
        ax.set_ylim(-0.44, 1.68)
        ax.set_aspect("equal")
        ax.axis("off")
        ax.set_title(title, fontsize=9.3, fontweight="bold", pad=6)
        if half_shade:
            ax.add_patch(FancyBboxPatch((-0.14, -0.14), 1.28, 1.28, boxstyle="round,pad=0.04",
                                        fc="#fde8e8", ec="#c1121f", lw=1.0, ls="--", zorder=0))
            ax.add_patch(FancyBboxPatch((0.31, 0.21), 1.28, 1.28, boxstyle="round,pad=0.04",
                                        fc="#e8f0fa", ec="#1f5aa6", lw=1.0, ls="--", zorder=0))
        for a, b in edges:
            ax.plot([pts[a][0], pts[b][0]], [pts[a][1], pts[b][1]], color="#cbd5e1", lw=1.0, zorder=1)
        for a, b in cycle_edges:
            ax.annotate("", xy=pts[b], xytext=pts[a],
                        arrowprops=dict(arrowstyle="-|>,head_width=0.22,head_length=0.35",
                                        color=color, lw=1.8, shrinkA=9, shrinkB=9), zorder=3)
        for idx, (x, y) in pts.items():
            fc = "#c1121f" if (half_shade and idx < 4) else (BLUE if idx < 4 else TEAL)
            ax.add_patch(Circle((x, y), 0.105, fc=fc, ec="white", lw=1.2, zorder=4))
            ax.text(x, y, f"w{idx}", color="white", ha="center", va="center", fontsize=6.8, fontweight="bold", zorder=5)

    draw_cube(axes[0], "(a) v0.2 Weak-Key Class\n(C[0]: {0..3} decoupled from {4..7})",
              [(0,1),(1,3),(3,2),(2,0)], RED, half_shade=True)
    axes[0].text(0.72, -0.34, "2^240 keys: 0 edges cross halves", ha="center", fontsize=7.0, color=RED)

    draw_cube(axes[1], "(b) v0.3 Cross-Half M0\n(2 disjoint 4-cycles, period 3)",
              [(0,1),(1,5),(5,4),(4,0),(2,3),(3,7),(7,6),(6,2)], ORANGE)
    axes[1].text(0.72, -0.34, "Requires 3:1 mux; L3 phase-2 = 0", ha="center", fontsize=7.0, color="#92400e")

    draw_cube(axes[2], "(c) v0.4 Hamiltonian 8-Cycle\n(i -> (i+5) mod 8, period 1)",
              [(0,5),(5,2),(2,7),(7,4),(4,1),(1,6),(6,3),(3,0)], BLUE)
    axes[2].text(0.72, -0.34, "6/8 cross halves; 8/8 flip parity; 0 muxes", ha="center", fontsize=6.6, color=BLUE)

    plt.tight_layout()
    _save(fig, "fig1_cube_hamiltonian")


def make_fig2_round_datapath() -> None:
    fig, ax = plt.subplots(figsize=(10.2, 4.1))
    ax.set_xlim(0, 12.2)
    ax.set_ylim(0, 5.0)
    ax.axis("off")
    ax.set_title("BDT-ARX v0.5 (Mix2) Round Function Datapath (4 Parallel 64-Bit Pairs + Mix2 + Zero-Mux pi_5)",
                 fontsize=10.2, fontweight="bold", pad=8)

    def box(x, y, w, h, txt, fc=LIGHT_BLUE, ec=BLUE, fs=7.8, bold=False):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.06,rounding_size=0.10",
                                    fc=fc, ec=ec, lw=1.1, zorder=2))
        ax.text(x + w/2, y + h/2, txt, ha="center", va="center", fontsize=fs,
                fontweight="bold" if bold else "normal", zorder=3)

    def arr(x1, y1, x2, y2, color=SLATE, lw=1.1):
        ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>,head_width=2.5,head_length=4",
                                     color=color, lw=lw, zorder=1))

    # Top: Key schedule bar
    box(0.5, 4.1, 11.2, 0.62,
        "Round-Key Schedule:  rk_{r,p} = K_{(r+p) mod 4}  +  (RC_{r mod 20} <<< sigma_p),   sigma = (0, 17, 31, 47)",
        fc=LIGHT_GRAY, ec=SLATE, fs=8.0, bold=True)

    # 4 parallel pairs
    ys = [3.05, 2.15, 1.25, 0.35]
    r1s = [13, 29, 43, 53]
    r2s = [7, 19, 31, 41]
    for p, y in enumerate(ys):
        e, o = 2 * p, 2 * p + 1
        # Input labels
        ax.text(0.45, y + 0.34, f"w{e}", ha="right", va="center", fontsize=8.0, fontweight="bold", color=BLUE)
        ax.text(0.45, y + 0.04, f"w{o}", ha="right", va="center", fontsize=8.0, fontweight="bold", color=TEAL)
        # XOR key
        box(0.85, y + 0.16, 1.15, 0.36, f"^ rk_{{r,{p}}}", fc="#fef3c7", ec=ORANGE, fs=7.6)
        arr(0.52, y + 0.34, 0.85, y + 0.34)
        # 2-op add
        box(2.45, y + 0.02, 1.65, 0.50, f"s{e} = (w{e}^rk) + w{o}\n(2-op add mod 2^64)", fc=LIGHT_BLUE, ec=BLUE, fs=6.7)
        arr(2.00, y + 0.34, 2.45, y + 0.34)
        arr(0.52, y + 0.04, 2.45, y + 0.12, color=TEAL)
        # XOR + ROTS1
        box(4.65, y - 0.04, 2.05, 0.34, f"a{o} = (w{o} ^ s{e}) <<< {r1s[p]}", fc=LIGHT_TEAL, ec=TEAL, fs=6.9)
        # ROTS2
        box(4.65, y + 0.35, 2.05, 0.28, f"a{e} = s{e} <<< {r2s[p]}", fc=LIGHT_BLUE, ec=BLUE, fs=6.9)
        arr(4.10, y + 0.42, 4.65, y + 0.49, color=BLUE)
        arr(4.10, y + 0.20, 4.65, y + 0.13, color=TEAL)
        arr(6.70, y + 0.49, 7.65, y + 0.42, color=BLUE)
        arr(6.70, y + 0.13, 7.65, y + 0.18, color=TEAL)
        # Small tap arrow from rk bar
        arr(1.42, 4.10 if p == 0 else 4.10, 1.42, y + 0.52, color="#b45309", lw=0.55)

    # Fixed permutation block (pure wiring)
    box(7.65, 0.30, 2.30, 3.40,
        "2-Stage Cross-Pair XOR\n(Stage A: even->odd, 11/23)\n(Stage B: odd->even, 17/37)\n0 adders, 0 carry chains\n\n"
        "Fixed Permutation pi_5\n(0->5->2->7->4->1->6->3->0)\n"
        "0 MUXF7 / 0 MUXF8\n6/8 cross halves; 8/8 flip",
        fc="#eef2ff", ec=BLUE, fs=7.0, bold=True)

    # Output + Feedforward note
    box(10.38, 1.15, 1.42, 1.70,
        "State\nRegister\nw'[0..7]\n\nAfter R rds:\n+ w^(0) (CTR)",
        fc=LIGHT_GRAY, ec=SLATE, fs=7.3, bold=True)
    arr(9.95, 2.0, 10.38, 2.0, color=BLUE, lw=1.6)

    plt.tight_layout()
    _save(fig, "fig2_round_datapath")


def make_fig3_fpga_streaming() -> None:
    fig, ax = plt.subplots(figsize=(10.2, 3.4))
    ax.set_xlim(0, 12.2)
    ax.set_ylim(0, 3.9)
    ax.axis("off")
    ax.set_title("Hardware Microarchitecture of bdt_arx_v5_stream (64-Bit Bus, 135 I/O Pins, 0 BRAMs / 0 DSPs)",
                 fontsize=10.0, fontweight="bold", pad=6)

    def box(x, y, w, h, txt, fc=LIGHT_GRAY, ec=SLATE, fs=7.5, bold=False):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.06,rounding_size=0.10",
                                    fc=fc, ec=ec, lw=1.1, zorder=2))
        ax.text(x + w/2, y + h/2, txt, ha="center", va="center", fontsize=fs,
                fontweight="bold" if bold else "normal", zorder=3)

    def arr(x1, y1, x2, y2, lbl="", color=SLATE, lx=0, ly=0):
        ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>,head_width=2.6,head_length=4.2",
                                     color=color, lw=1.2, zorder=1))
        if lbl:
            ax.text((x1+x2)/2 + lx, (y1+y2)/2 + ly, lbl, ha="center", va="center", fontsize=6.8, color=color)

    ax.text(0.18, 2.25, "data_in[63:0]\nload_key\nload_blk\nstart\nread_out\nclk, rst_n\n(70 IBUF)",
            ha="left", va="center", fontsize=7.0, fontweight="bold", color=SLATE)
    box(1.9, 2.55, 2.0, 0.85, "key_reg[255:0]\n4 cyc shift-in", fc="#fef3c7", ec=ORANGE, fs=7.5, bold=True)
    box(1.9, 1.25, 2.0, 0.85, "blk_reg[511:0]\n8 cyc shift-in", fc=LIGHT_BLUE, ec=BLUE, fs=7.5, bold=True)
    box(1.9, 0.30, 2.0, 0.65, "FSM + rcnt[4:0]\n17 cyc (R=16)", fc=LIGHT_GRAY, ec=SLATE, fs=7.2, bold=True)

    box(4.6, 1.25, 1.6, 1.55, "state[511:0]\nRegister\n(512 FDCE)", fc=LIGHT_TEAL, ec=TEAL, fs=7.5, bold=True)
    box(6.8, 1.25, 2.1, 1.55, "bdt_arx_v5_round\n4x 2-op add + rot\nMix2 XOR + fixed pi_5\n0 MUXF7 / 0 MUXF8", fc=LIGHT_BLUE, ec=BLUE, fs=7.1, bold=True)
    box(4.6, 3.05, 4.3, 0.55, "NUMS RC[0..19] Constant Table (20 x 64-bit, combinational)", fc=LIGHT_GRAY, ec=SLATE, fs=7.2, bold=True)
    box(9.5, 1.25, 1.65, 1.55, "out_reg[511:0]\n8:1 64-bit Mux\n8 cyc shift-out", fc=LIGHT_TEAL, ec=TEAL, fs=7.3, bold=True)

    ax.text(11.35, 2.02, "data_out\n[63:0]\ndone\n(65 OBUF)", ha="left", va="center", fontsize=7.0, fontweight="bold", color=SLATE)

    arr(1.38, 2.95, 1.9, 2.95, color=ORANGE)
    arr(1.38, 1.68, 1.9, 1.68, color=BLUE)
    arr(3.9, 1.68, 4.6, 1.68, color=BLUE)
    arr(6.2, 1.85, 6.8, 1.85, color=TEAL)
    # Clean feedback path below both boxes (no oversized arrowhead!)
    ax.plot([7.85, 7.85, 5.40, 5.40], [1.20, 0.72, 0.72, 1.15], color=BLUE, lw=1.3, zorder=1)
    ax.add_patch(FancyArrowPatch((5.40, 1.05), (5.40, 1.24), arrowstyle="-|>,head_width=3.0,head_length=4.5",
                                 color=BLUE, lw=1.3, zorder=3))
    ax.text(6.62, 0.50, "round_out (16 iterations)", ha="center", fontsize=7.1, color=BLUE, fontweight="bold")
    arr(8.9, 2.02, 9.5, 2.02, color=TEAL)
    arr(11.15, 2.02, 11.32, 2.02, color=SLATE)
    arr(3.9, 2.95, 6.8, 2.55, color=ORANGE)
    arr(7.85, 3.05, 7.85, 2.80, color=SLATE)
    arr(3.9, 0.62, 5.4, 1.25, color=SLATE)

    plt.tight_layout()
    _save(fig, "fig3_fpga_streaming")


def make_fig4_software_bench() -> None:
    labels = [
        "AES-256\n(CT reg)", "ChaCha20\n(CTR 1MiB)", "BDT-20 v0.5\n(CTR 1MiB)",
        "BDT-20 v0.5\n(4-way)", "BDT-16 v0.5\n(CTR 1MiB)", "BDT-16 v0.5\n(scalar)",
        "BDT-16 v0.5\n(4-way)", "ChaCha20\n(reg)", "BDT-16 v0.4*\n(4-way)", "ChaCha8\n(reg)",
    ]
    meds = np.array([0.81, 585.40, 423.15, 468.76, 511.18, 547.91, 575.61, 593.76, 1278.57, 1845.63])
    mins = np.array([0.78, 439.23, 294.94, 384.34, 437.82, 469.00, 558.20, 562.93, 1244.41, 1730.03])
    maxs = np.array([0.82, 590.31, 424.32, 480.57, 513.66, 559.69, 600.32, 610.35, 1385.85, 1869.32])
    yerr = np.vstack([meds - mins, maxs - meds])
    colors = ["#94a3b8", "#cbd5e1", TEAL, BLUE, TEAL, "#457b9d", BLUE, "#94a3b8", "#fca5a5", "#94a3b8"]

    fig, ax = plt.subplots(figsize=(9.8, 3.8))
    x = np.arange(len(labels))
    bars = ax.bar(x, meds, yerr=yerr, capsize=3, error_kw={"lw": 0.9, "ecolor": "#222"},
                  color=colors, edgecolor="black", lw=0.6)
    ax.set_yscale("log")
    ax.set_ylim(0.3, 4500)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=7.4)
    ax.set_ylabel("Median Throughput (MB/s, log scale)")
    ax.set_title("Unified 7-Trial Pure Portable Rust Benchmark (No SIMD, No AES-NI, No Lookup Tables)")
    ax.grid(axis="y", linestyle=":", alpha=0.55)
    for b, m, hi in zip(bars, meds, maxs):
        txt = f"{m:,.0f}" if m >= 100 else f"{m:.2f}"
        ax.text(b.get_x() + b.get_width()/2, hi * 1.18, txt, ha="center", va="bottom",
                fontsize=7.3, fontweight="bold" if m in (585.74, 1049.88, 1278.57) else "normal")
    plt.tight_layout()
    _save(fig, "fig4_software_bench")


def make_fig5_attack_comparison() -> None:
    fig, axes = plt.subplots(1, 3, figsize=(10.2, 3.4), sharey=True)
    panels = [
        ("v0.3 (zero weak keys)", [4,6,8,12,16], [0.5000,0.5000,0.5000,0.0591,0.0028], [0.5000,0.5000,0.5000,0.0255,0.0041], [0.5000,0.5000,0.5000,0.0085,0.0039], [0.1498,0.0042,0.0040,0.0041,0.0035]),
        ("v0.4 (2^-15 bounce break)", [4,6,8,12,16,20], [0.5000,0.5000,0.4886,0.0268,0.0024,0.0029], [0.5000,0.5000,0.4833,0.0140,0.0033,0.0041], [0.5000,0.5000,0.4058,0.0054,0.0038,0.0037], [0.0124,0.0043,0.0037,0.0042,0.0041,0.0046]),
        ("v0.5 Mix2 (noise at R=6!)", [4,6,8,12,16,20], [0.0028,0.0027,0.0026,0.0026,0.0026,0.0032], [0.4770,0.0043,0.0043,0.0041,0.0038,0.0036], [0.0048,0.0039,0.0038,0.0039,0.0048,0.0037], [0.0036,0.0038,0.0039,0.0038,0.0035,0.0041]),
    ]
    for ax, (title, rs, diff, rk_c, rk_m, rot) in zip(axes, panels):
        ax.plot(rs, diff, "-o", lw=1.8, color=BLUE, label="MK-Diff (e0)")
        ax.plot(rs, rk_c, "-D", lw=1.6, color=RED, label="RK-Cancel / RK")
        ax.plot(rs, rk_m, "-^", lw=1.5, color=ORANGE, label="RK-MSB / Lin")
        if rot is not None:
            ax.plot(rs, rot, "-s", lw=1.5, color=TEAL, label="Rotational (<<<1)")
        ax.axhline(0.006, color="#475569", ls="--", lw=0.9, label="Noise floor")
        ax.set_yscale("log")
        ax.set_ylim(0.001, 0.9)
        ax.set_xticks(rs)
        ax.set_xlabel("Rounds (R)")
        ax.set_title(title, fontsize=9.4, fontweight="bold")
        ax.grid(axis="y", ls=":", alpha=0.5)
    axes[0].set_ylabel("Max Observed Bias |P - 0.5|")
    handles, labels_l = axes[2].get_legend_handles_labels()
    fig.legend(handles, labels_l, loc="lower center", ncol=5, frameon=True, fontsize=7.2, bbox_to_anchor=(0.5, -0.05))
    plt.tight_layout(rect=[0, 0.04, 1, 1])
    _save(fig, "fig5_attack_comparison")


def make_fig6_milp_bounds() -> None:
    fig, axes = plt.subplots(1, 2, figsize=(9.8, 3.5))
    # Panel A: Proven exact OPT & Sub-Additive Lower Bounds (ALL 2^256 keys!)
    rs = np.array([1, 2, 3, 4, 6, 8, 12, 16, 20])
    lb_diff_v5 = np.array([0, 3, 4, 6, 9, 12, 18, 24, 30])
    lb_diff_v4 = np.array([0, 1, 2, 3, 5, 7, 11, 15, 19])
    lb_lin_v4  = np.array([0, 0, 1, 1, 2, 2, 4, 5, 6])

    axes[0].step(rs, lb_diff_v5, where="post", lw=2.2, color=BLUE, label="v0.5 Diff LB (3*floor(R/2), >=24@16)")
    axes[0].plot(rs, lb_diff_v4, "--o", lw=1.6, color=RED, markersize=4, label="v0.4 Exact OPT_diff (R-1, 15@16 BREAK!)")
    axes[0].step(rs, lb_lin_v4, where="post", lw=1.7, color=TEAL, label="v0.4 Lin LB (floor R/3, OPT(3)=1)")
    axes[0].axhline(0, color="#64748b", ls=":", lw=1.2, label="v0.2 Weak-key Diff = 0 (all R)")
    axes[0].set_xlabel("Rounds (R)")
    axes[0].set_ylabel("Trail Weight (bits)")
    axes[0].set_title("(A) Proven Bounds: v0.5 vs. Broken v0.4 & v0.2")
    axes[0].grid(axis="y", ls=":", alpha=0.5)
    axes[0].legend(fontsize=6.8, loc="upper left", frameon=True)

    # Panel B: Exact Z3 SMT Prover (v0.4 vs v0.5) through R=6
    r_v4 = [1, 2, 3, 4, 5, 6]
    opt_v4 = [0, 1, 2, 3, 4, 5]
    r_v5 = [1, 2, 3, 4, 5]
    lb_v5 = [0, 3, 4, 6, 7]

    axes[1].plot(r_v4, opt_v4, "--s", lw=1.8, color=RED, label="v0.4 Exact Z3 OPT_diff (w3->w7 bounce)")
    axes[1].plot(r_v5, lb_v5, "-o", lw=2.1, color=BLUE, label="v0.5 Proven Z3 LB (OPT(2)=3)")
    axes[1].plot([1, 2], [0, 2], ":^", lw=1.7, color=TEAL, label="v0.5 HiGHS Lin UB (R=2: 2 vs 0)")
    axes[1].set_xticks([1, 2, 3, 4, 5, 6])
    axes[1].set_xlabel("Rounds (R)")
    axes[1].set_ylabel("Differential / Linear Weight")
    axes[1].set_title("(B) Exact 64-Bit Z3 SMT Growth (R=1..6)")
    axes[1].grid(axis="y", ls=":", alpha=0.5)
    axes[1].legend(fontsize=7.0, loc="upper left", frameon=True)

    plt.tight_layout()
    _save(fig, "fig6_milp_bounds")


def make_fig7_nist_suite() -> None:
    tests = ["Monobit", "Block Freq\n(M=128)", "Runs", "Longest Run\n(M=10000)", "CumSum\n(Fwd)",
             "CumSum\n(Bwd)", "Approx\nEntropy", "Serial\n(p1)", "Serial\n(p2)"]
    p_v3 = [0.8415, 0.1768, 0.9586, 0.7497, 0.9959, 0.9481, 0.8470, 0.9789, 0.9585]
    p_v4 = [0.2412, 0.4202, 0.7898, 0.5525, 0.1963, 0.2361, 0.2153, 0.4854, 0.7887]
    p_v5 = [0.2510, 0.3369, 0.1234, 0.3881, 0.1167, 0.2491, 0.1430, 0.1571, 0.1226]

    fig, ax = plt.subplots(figsize=(9.8, 3.3))
    x = np.arange(len(tests))
    w = 0.26
    ax.bar(x - w, p_v3, width=w, color="#94a3b8", edgecolor="black", lw=0.45, label="v0.3 (zero weak keys)")
    ax.bar(x,     p_v4, width=w, color="#457b9d", edgecolor="black", lw=0.45, label="v0.4 (2^-15 break)")
    ax.bar(x + w, p_v5, width=w, color=TEAL,      edgecolor="black", lw=0.45, label="v0.5 Mix2 (flagship)")
    ax.axhline(0.01, color=RED, ls="--", lw=1.3, label="Pass threshold (p = 0.01)")
    ax.set_xticks(x)
    ax.set_xticklabels(tests, fontsize=7.8)
    ax.set_ylim(0, 1.32)
    ax.set_ylabel("p-value")
    ax.set_title("NIST SP 800-22 Subset (8 Tests / 9 p-values) on 1,000,000 Live Bits (All 27/27 PASS)")
    ax.grid(axis="y", ls=":", alpha=0.5)
    ax.legend(loc="upper center", ncol=4, frameon=True, fontsize=7.2, bbox_to_anchor=(0.5, 0.99))
    plt.tight_layout()
    _save(fig, "fig7_nist_suite")


def make_fig8_fpga_headtohead() -> None:
    fig, axes = plt.subplots(1, 2, figsize=(9.8, 3.6))
    # Panel A: Xilinx 7-series LUT & MUXF7+F8 collapse v0.2 -> v0.3 -> v0.4 -> v0.5
    vers = ["v0.2 core\n(1,284 pins)", "v0.3 stream\n(135 pins)", "v0.4 stream\n(135 pins)", "v0.5 stream\n(+Mix2, 0 extra)"]
    luts = [5452, 2873, 2060, 2060]
    muxs = [750 + 221, 369, 0, 0]
    x = np.arange(len(vers))
    w = 0.34
    b1 = axes[0].bar(x - w/2, luts, width=w, color=BLUE, edgecolor="black", lw=0.6, label="Total LUTs (LUT1-6)")
    b2 = axes[0].bar(x + w/2, muxs, width=w, color=TEAL, edgecolor="black", lw=0.6, label="Wide Muxes (MUXF7+F8)")
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(vers, fontsize=7.1)
    axes[0].set_ylabel("Xilinx 7-Series Primitives")
    axes[0].set_ylim(0, 6400)
    axes[0].set_title("(A) Yosys 0.52 Xilinx 7-Series Area Collapse")
    axes[0].grid(axis="y", ls=":", alpha=0.5)
    axes[0].legend(fontsize=7.3, loc="upper right", frameon=True)
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        axes[0].text(bar.get_x() + bar.get_width()/2, h + 110, f"{int(h):,}", ha="center", va="bottom", fontsize=7.2)

    # Panel B: KAT-verified Lattice ECP5-85F head-to-head (CI 51777033779)
    cores = ["ChaCha20\n(RFC 8439)", "BDT-16 v0.5\n(Mix2, 0 mux)", "BDT-16 v0.4*\n(2^-15 break)", "Ascon-128\n(p^12)"]
    mbps = [178.6, 318.9, 362.8, 676.7]
    eff  = [55.3, 87.1, 125.5, 330.7]
    x2 = np.arange(len(cores))
    b3 = axes[1].bar(x2 - w/2, mbps, width=w, color=BLUE, edgecolor="black", lw=0.6, label="Core Throughput (MB/s)")
    b4 = axes[1].bar(x2 + w/2, eff,  width=w, color=ORANGE, edgecolor="black", lw=0.6, label="Efficiency (MB/s/kLUT)")
    axes[1].set_xticks(x2)
    axes[1].set_xticklabels(cores, fontsize=7.6)
    axes[1].set_ylabel("MB/s  /  MB/s/kLUT")
    axes[1].set_ylim(0, 810)
    axes[1].set_title("(B) ECP5-85F P&R Head-to-Head (KAT-Verified)")
    axes[1].grid(axis="y", ls=":", alpha=0.5)
    axes[1].legend(fontsize=7.2, loc="upper left", frameon=True)
    for bar in list(b3) + list(b4):
        h = bar.get_height()
        axes[1].text(bar.get_x() + bar.get_width()/2, h + 14, f"{h:.0f}", ha="center", va="bottom", fontsize=7.2)

    plt.tight_layout()
    _save(fig, "fig8_fpga_headtohead")


if __name__ == "__main__":
    make_fig1_cube_hamiltonian()
    make_fig2_round_datapath()
    make_fig3_fpga_streaming()
    make_fig4_software_bench()
    make_fig5_attack_comparison()
    make_fig6_milp_bounds()
    make_fig7_nist_suite()
    make_fig8_fpga_headtohead()
    print("Generated all 8 ToSC vector figures (PDF + PNG) in", OUT_DIR)
