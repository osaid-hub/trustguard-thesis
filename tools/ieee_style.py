import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
NAVY = "#1f3b73"; K_GREY = "#666666"; A_GREY = "#999999"; RUST = "#a6461a"; LIGHT = "#dddddd"
STYLE = {"TrustGuard": (NAVY, "-", "o"), "Kernel-only": (K_GREY, "--", "s"), "Application-only": (A_GREY, ":", "^")}
def apply():
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["Liberation Sans", "Arial", "Helvetica", "DejaVu Sans"],
        "font.size": 7.5, "axes.labelsize": 7.5, "axes.titlesize": 7.2,
        "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 6.8,
        "legend.frameon": False, "axes.linewidth": 0.8, "lines.linewidth": 1.1,
        "xtick.major.width": 0.8, "ytick.major.width": 0.8,
        "axes.spines.top": False, "axes.spines.right": False,
        "axes.grid": True, "grid.color": LIGHT, "grid.linewidth": 0.6, "axes.axisbelow": True,
        "pdf.fonttype": 42, "ps.fonttype": 42,
        "figure.facecolor": "white", "savefig.facecolor": "white"})
def save(fig, path_no_ext):
    fig.savefig(path_no_ext + ".pdf", bbox_inches="tight", pad_inches=0.02)
    fig.savefig(path_no_ext + ".png", dpi=600, bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)
