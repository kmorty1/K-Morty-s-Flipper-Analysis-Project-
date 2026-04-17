#!/usr/bin/env python3
"""
Flipper Zero Capture Analyzer
==============================
Parses .sub, .rfid, and .nfc capture files from the Flipper Zero.
Detects fixed-code vs rolling-code signals, and flags potential replay
attack candidates by comparing captures for duplicates.

Usage:
    # Analyze a single file
    python flipper_analyzer.py captures/garage.sub

    # Analyze all captures in a directory
    python flipper_analyzer.py captures/

    # Compare two specific files for replay risk
    python flipper_analyzer.py captures/attempt1.sub captures/attempt2.sub
"""

import os
import sys
import re
import json
import hashlib
from pathlib import Path
from collections import defaultdict
from datetime import datetime


# ─────────────────────────────────────────────
# FILE PARSERS
# ─────────────────────────────────────────────

def parse_sub(filepath):
    """
    Parse a Flipper Zero .sub (Sub-GHz) capture file.
    These are plain-text files with key: value headers followed by
    raw RAW_Data lines (pulse/gap timing sequences).
    """
    result = {
        "file": str(filepath),
        "type": "sub",
        "protocol": None,
        "frequency": None,
        "preset": None,
        "bit_count": None,
        "key": None,
        "raw_data": [],
    }

    with open(filepath, "r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line.startswith("Frequency:"):
                result["frequency"] = line.split(":", 1)[1].strip()
            elif line.startswith("Preset:"):
                result["preset"] = line.split(":", 1)[1].strip()
            elif line.startswith("Protocol:"):
                result["protocol"] = line.split(":", 1)[1].strip()
            elif line.startswith("Bit:"):
                result["bit_count"] = line.split(":", 1)[1].strip()
            elif line.startswith("Key:"):
                result["key"] = line.split(":", 1)[1].strip()
            elif line.startswith("RAW_Data:"):
                raw = line.split(":", 1)[1].strip()
                result["raw_data"].append(raw)

    return result


def parse_rfid(filepath):
    """
    Parse a Flipper Zero .rfid capture file.
    These contain the card protocol type and the raw key/data bytes.
    """
    result = {
        "file": str(filepath),
        "type": "rfid",
        "protocol": None,
        "key": None,
    }

    with open(filepath, "r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line.startswith("Protocol:"):
                result["protocol"] = line.split(":", 1)[1].strip()
            elif line.startswith("Key:"):
                result["key"] = line.split(":", 1)[1].strip()

    return result


def parse_nfc(filepath):
    """
    Parse a Flipper Zero .nfc capture file.
    NFC files contain card type, UID, and optionally sector data.
    """
    result = {
        "file": str(filepath),
        "type": "nfc",
        "device_type": None,
        "uid": None,
        "atqa": None,
        "sak": None,
        "data_blocks": [],
    }

    with open(filepath, "r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line.startswith("Device type:"):
                result["device_type"] = line.split(":", 1)[1].strip()
            elif line.startswith("UID:"):
                result["uid"] = line.split(":", 1)[1].strip()
            elif line.startswith("ATQA:"):
                result["atqa"] = line.split(":", 1)[1].strip()
            elif line.startswith("SAK:"):
                result["sak"] = line.split(":", 1)[1].strip()
            elif line.startswith("Block") and ":" in line:
                result["data_blocks"].append(line)

    return result


def load_capture(filepath):
    """Route a file to the correct parser based on extension."""
    ext = Path(filepath).suffix.lower()
    if ext == ".sub":
        return parse_sub(filepath)
    elif ext == ".rfid":
        return parse_rfid(filepath)
    elif ext == ".nfc":
        return parse_nfc(filepath)
    else:
        print(f"  [!] Unsupported file type: {filepath}")
        return None


def load_directory(dirpath):
    """Recursively find and load all supported capture files in a directory."""
    captures = []
    supported = {".sub", ".rfid", ".nfc"}
    for path in sorted(Path(dirpath).rglob("*")):
        if path.suffix.lower() in supported:
            cap = load_capture(path)
            if cap:
                captures.append(cap)
    return captures


# ─────────────────────────────────────────────
# FIXED-CODE vs ROLLING-CODE DETECTION
# ─────────────────────────────────────────────

# These Sub-GHz protocols use static codes — same key every transmission.
# They are trivially vulnerable to replay attacks.
FIXED_CODE_PROTOCOLS = {
    "Princeton", "Nice FLO", "CAME", "Holtek", "Holtek HT12X",
    "GangQi", "Doitrand", "Clemsa", "Ansonic", "SMC5326",
    "Linear", "Linear Delta 3", "ALUTECH AT-4N",
}

# These use algorithms (KeeLoq, AUT64, etc.) that generate a new code
# each press. A captured code cannot simply be replayed.
ROLLING_CODE_PROTOCOLS = {
    "KeeLoq", "KeeLoq common", "BFT Mitto", "Somfy Telis",
    "Somfy Keytis", "Chamberlain", "FAAC SLH", "HCS101",
    "HCS200", "HCS300", "HCS301", "HCS320", "HCS360",
    "HCS410", "Marantec Digital", "Hormann BiSecur",
    "GTO/CAME STYLO", "Phoenix V2",
}

def classify_protocol(capture):
    """
    Determine whether a Sub-GHz capture uses a fixed or rolling code.
    For RFID, EM4100/HIDProx-family cards are always fixed (no rolling codes exist).
    Returns a dict with classification and replay risk rating.
    """
    proto = capture.get("protocol") or ""
    cap_type = capture.get("type")

    if cap_type == "rfid":
        # All common LF RFID cards (EM4100, HID, Indala) transmit a static ID.
        # There is no rolling code equivalent in 125kHz RFID.
        return {
            "code_type": "Fixed",
            "replay_risk": "HIGH",
            "note": f"LF RFID ({proto}) always transmits a static ID — trivially clonable."
        }

    if cap_type == "nfc":
        uid = capture.get("uid", "")
        # MIFARE Classic has a fixed UID but sector data may be encrypted.
        # UID-only systems (common in access control) are still vulnerable.
        return {
            "code_type": "Fixed UID",
            "replay_risk": "MEDIUM-HIGH",
            "note": "NFC UID is static. If access system validates UID only, vulnerable to clone attack."
        }

    if cap_type == "sub":
        if proto in FIXED_CODE_PROTOCOLS:
            return {
                "code_type": "Fixed",
                "replay_risk": "HIGH",
                "note": f"{proto} transmits the same code every press. Single capture is sufficient for replay."
            }
        elif proto in ROLLING_CODE_PROTOCOLS:
            return {
                "code_type": "Rolling",
                "replay_risk": "LOW",
                "note": f"{proto} uses a counter-based algorithm. Captured codes cannot be directly replayed."
            }
        elif proto == "RAW" or not proto:
            # RAW captures need manual analysis — could be either.
            return {
                "code_type": "Unknown (RAW)",
                "replay_risk": "UNKNOWN",
                "note": "RAW capture requires manual signal analysis to determine code type."
            }
        else:
            return {
                "code_type": "Unrecognized Protocol",
                "replay_risk": "UNKNOWN",
                "note": f"Protocol '{proto}' not in known fixed/rolling lists. Research required."
            }

    return {"code_type": "N/A", "replay_risk": "N/A", "note": ""}


# ─────────────────────────────────────────────
# DUPLICATE / REPLAY COMPARISON
# ─────────────────────────────────────────────

def fingerprint(capture):
    """
    Generate a canonical fingerprint for a capture to detect duplicates.
    For keyed captures (RFID, most Sub-GHz), the key IS the fingerprint.
    For RAW Sub-GHz, we hash the full RAW_Data sequence.
    For NFC, we use the UID.
    """
    cap_type = capture.get("type")

    if cap_type == "rfid":
        return ("rfid", capture.get("protocol", ""), capture.get("key", ""))

    if cap_type == "nfc":
        return ("nfc", capture.get("uid", ""))

    if cap_type == "sub":
        key = capture.get("key")
        if key:
            # Decoded protocol with a known key value
            return ("sub_keyed", capture.get("protocol", ""), key)
        else:
            # RAW capture — hash the timing data for comparison
            raw_blob = "|".join(capture.get("raw_data", []))
            raw_hash = hashlib.sha256(raw_blob.encode()).hexdigest()[:16]
            return ("sub_raw", capture.get("frequency", ""), raw_hash)

    return ("unknown", str(capture.get("file", "")))


def find_duplicates(captures):
    """
    Group captures by fingerprint. Any group with more than one file
    means those captures recorded the same code — a replay attack
    using any one of them would work against the target system.
    """
    groups = defaultdict(list)
    for cap in captures:
        fp = fingerprint(cap)
        groups[fp].append(cap)

    duplicates = {k: v for k, v in groups.items() if len(v) > 1}
    return duplicates


# ─────────────────────────────────────────────
# REPORT GENERATION
# ─────────────────────────────────────────────

RISK_ORDER = {"HIGH": 0, "MEDIUM-HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4, "N/A": 5}

def severity_badge(risk):
    badges = {
        "HIGH":        "🔴 HIGH",
        "MEDIUM-HIGH": "🟠 MEDIUM-HIGH",
        "MEDIUM":      "🟡 MEDIUM",
        "LOW":         "🟢 LOW",
        "UNKNOWN":     "⚪ UNKNOWN",
        "N/A":         "  N/A",
    }
    return badges.get(risk, risk)


def generate_report(captures, duplicates):
    lines = []
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines.append("=" * 65)
    lines.append("  FLIPPER ZERO CAPTURE ANALYSIS REPORT")
    lines.append(f"  Generated: {ts}")
    lines.append("=" * 65)
    lines.append(f"\n  Files analyzed: {len(captures)}")
    lines.append(f"  Duplicate code groups found: {len(duplicates)}\n")

    # Sort captures by replay risk severity
    analyzed = []
    for cap in captures:
        classification = classify_protocol(cap)
        analyzed.append((cap, classification))
    analyzed.sort(key=lambda x: RISK_ORDER.get(x[1]["replay_risk"], 99))

    lines.append("─" * 65)
    lines.append("  INDIVIDUAL FILE ANALYSIS")
    lines.append("─" * 65)

    for cap, cls in analyzed:
        fname = Path(cap["file"]).name
        lines.append(f"\n  File     : {fname}")
        lines.append(f"  Type     : {cap['type'].upper()}")

        if cap["type"] == "sub":
            lines.append(f"  Protocol : {cap.get('protocol') or 'RAW / Unknown'}")
            lines.append(f"  Frequency: {cap.get('frequency') or 'N/A'}")
            if cap.get("key"):
                lines.append(f"  Key      : {cap['key']}")
        elif cap["type"] == "rfid":
            lines.append(f"  Protocol : {cap.get('protocol') or 'Unknown'}")
            lines.append(f"  Key      : {cap.get('key') or 'N/A'}")
        elif cap["type"] == "nfc":
            lines.append(f"  Device   : {cap.get('device_type') or 'Unknown'}")
            lines.append(f"  UID      : {cap.get('uid') or 'N/A'}")

        lines.append(f"  Code Type: {cls['code_type']}")
        lines.append(f"  Risk     : {severity_badge(cls['replay_risk'])}")
        lines.append(f"  Note     : {cls['note']}")

    if duplicates:
        lines.append("\n" + "─" * 65)
        lines.append("  ⚠  DUPLICATE / REPLAY CANDIDATES")
        lines.append("─" * 65)
        lines.append("  The following groups contain identical codes captured")
        lines.append("  across multiple files. Any single capture from each")
        lines.append("  group could be used to replay the signal.\n")

        for i, (fp, group) in enumerate(duplicates.items(), 1):
            lines.append(f"  Group {i}  ({fp[0].upper()} · {fp[1]})")
            for cap in group:
                lines.append(f"    → {Path(cap['file']).name}")
            lines.append("")
    else:
        lines.append("\n  ✓  No duplicate codes detected across captures.\n")

    lines.append("─" * 65)
    lines.append("  SUMMARY TABLE")
    lines.append("─" * 65)
    lines.append(f"  {'FILE':<30} {'TYPE':<6} {'RISK':<14} {'CODE TYPE'}")
    lines.append(f"  {'-'*28} {'-'*4} {'-'*12} {'-'*16}")
    for cap, cls in analyzed:
        fname = Path(cap["file"]).name[:28]
        lines.append(
            f"  {fname:<30} {cap['type'].upper():<6} "
            f"{cls['replay_risk']:<14} {cls['code_type']}"
        )

    lines.append("\n" + "=" * 65)
    return "\n".join(lines)


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────

def main():
    args = sys.argv[1:]

    if not args:
        print(__doc__)
        sys.exit(0)

    captures = []

    for arg in args:
        path = Path(arg)
        if not path.exists():
            print(f"[!] Path not found: {arg}")
            continue
        if path.is_dir():
            found = load_directory(path)
            print(f"[+] Loaded {len(found)} capture(s) from {arg}/")
            captures.extend(found)
        else:
            cap = load_capture(path)
            if cap:
                print(f"[+] Loaded: {path.name}")
                captures.append(cap)

    if not captures:
        print("[!] No valid capture files found.")
        sys.exit(1)

    duplicates = find_duplicates(captures)
    report = generate_report(captures, duplicates)
    print("\n" + report)

    # Optionally save report to file
    report_path = Path("flipper_analysis_report.txt")
    with open(report_path, "w") as f:
        f.write(report)
    print(f"\n[+] Report saved to: {report_path}")


if __name__ == "__main__":
    main()
