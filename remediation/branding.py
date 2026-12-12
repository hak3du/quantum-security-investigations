"""Terminal identity and evidence-status notices for Quantum Security Investigations."""
import os
import sys


def _supports_color():
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def print_banner():
    if _supports_color():
        cyan, violet, reset, bold = "\033[96m", "\033[95m", "\033[0m", "\033[1m"
    else:
        cyan = violet = reset = bold = ""

    mark = (
        "      /\\       "
        "\n     /  \\      "
        "\n    / /\\ \\     "
        "\n   /_/  \\_\\    "
    )
    print(f"{cyan}{mark}{reset}")
    print(f"{bold}{violet}  TONY  //  QUANTUM SECURITY INVESTIGATIONS{reset}")
    print(f"{cyan}  CONTROLLED RESEARCH  |  REMEDIATION  |  EVIDENCE{reset}")
    print("  " + "─" * 58)


def print_safety_notice():
    print("\n[SAFETY / INTEGRITY]")
    print("  SHA-256 hashes recorded for generated evidence artifacts.")
    print("  Malware scan: NOT PERFORMED.")
    print("  Integrity hashes do not certify software as clean or malware-free.")
    print("  Run only the remediated local application; keep vulnerable labs isolated.")
