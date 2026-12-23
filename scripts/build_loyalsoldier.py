#!/usr/bin/env python3
"""Parse Loyalsoldier geoip.dat / geosite.dat and compile sing-box v3 .srs rulesets."""

from __future__ import annotations

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys

SRS_VERSION = 3

REQUIRED_GEOIP = (
    "cn.srs",
    "private.srs",
    "telegram.srs",
    "cloudflare.srs",
)
REQUIRED_GEOSITE = (
    "cn.srs",
    "gfw.srs",
    "geolocation-!cn.srs",
    "google-cn.srs",
    "apple-cn.srs",
    "category-ads-all.srs",
)


def read_varint(buf: memoryview, pos: int, end: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= end:
            raise ValueError("Truncated varint in protobuf stream")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("Varint exceeds 64-bit limit")


def iter_fields(buf: memoryview, start: int, end: int):
    pos = start
    while pos < end:
        tag, pos = read_varint(buf, pos, end)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise ValueError("Invalid protobuf field number 0")
        if wire_type == 0:
            val, pos = read_varint(buf, pos, end)
            yield field_num, 0, val
        elif wire_type == 1:
            if pos + 8 > end:
                raise ValueError("Truncated 64-bit field")
            pos += 8
        elif wire_type == 2:
            length, pos = read_varint(buf, pos, end)
            slice_end = pos + length
            if slice_end > end:
                raise ValueError("Truncated length-delimited field")
            yield field_num, 2, (pos, slice_end)
            pos = slice_end
        elif wire_type == 5:
            if pos + 4 > end:
                raise ValueError("Truncated 32-bit field")
            pos += 4
        else:
            raise ValueError(f"Unsupported protobuf wire type: {wire_type}")


def validate_code(raw: str) -> str:
    code = raw.strip().lower()
    if not code:
        raise ValueError("Empty category code")
    if "/" in code or "\\" in code or ".." in code or "\x00" in code:
        raise ValueError(f"Unsafe category code: {raw!r}")
    if any(ch.isspace() or ord(ch) < 32 for ch in code):
        raise ValueError(f"Invalid whitespace/control character in code: {raw!r}")
    return code


def parse_geoip(data: bytes) -> dict[str, tuple[set[str], bool]]:
    buf = memoryview(data)
    cidrs_by_code: dict[str, set[str]] = defaultdict(set)
    invert_by_code: dict[str, bool] = {}

    for f_num, w_type, val in iter_fields(buf, 0, len(buf)):
        if f_num != 1 or w_type != 2:
            continue
        e_start, e_end = val
        raw_code = ""
        reverse_match = False
        entry_cidrs: list[str] = []

        for ef, ew, ev in iter_fields(buf, e_start, e_end):
            if ef == 1 and ew == 2:
                raw_code = bytes(buf[ev[0] : ev[1]]).decode("utf-8")
            elif ef == 2 and ew == 2:
                ip_bytes = b""
                prefix = 0
                for cf, cw, cv in iter_fields(buf, ev[0], ev[1]):
                    if cf == 1 and cw == 2:
                        ip_bytes = bytes(buf[cv[0] : cv[1]])
                    elif cf == 2 and cw == 0:
                        prefix = cv
                if len(ip_bytes) == 4:
                    if not (0 <= prefix <= 32):
                        raise ValueError(f"Invalid IPv4 prefix: {prefix}")
                    ip_obj = ipaddress.IPv4Address(ip_bytes)
                elif len(ip_bytes) == 16:
                    if not (0 <= prefix <= 128):
                        raise ValueError(f"Invalid IPv6 prefix: {prefix}")
                    ip_obj = ipaddress.IPv6Address(ip_bytes)
                else:
                    raise ValueError(f"Invalid IP byte length: {len(ip_bytes)}")
                net = ipaddress.ip_network((ip_obj, prefix), strict=False)
                entry_cidrs.append(str(net))
            elif ef == 3 and ew == 0:
                reverse_match = bool(ev)

        if not raw_code:
            continue
        code = validate_code(raw_code)
        if code in invert_by_code and invert_by_code[code] != reverse_match:
            raise ValueError(f"Conflicting reverse_match flag for geoip:{code}")
        invert_by_code[code] = reverse_match
        cidrs_by_code[code].update(entry_cidrs)

    result: dict[str, tuple[set[str], bool]] = {}
    for code, cidrs in cidrs_by_code.items():
        if cidrs:
            result[code] = (cidrs, invert_by_code[code])
    return result


def parse_geosite(data: bytes) -> dict[str, list[tuple[int, str]]]:
    buf = memoryview(data)
    categories: dict[str, list[tuple[int, str]]] = defaultdict(list)

    for f_num, w_type, val in iter_fields(buf, 0, len(buf)):
        if f_num != 1 or w_type != 2:
            continue
        e_start, e_end = val
        raw_code = ""
        domains: list[tuple[int, str, list[str]]] = []

        for ef, ew, ev in iter_fields(buf, e_start, e_end):
            if ef == 1 and ew == 2:
                raw_code = bytes(buf[ev[0] : ev[1]]).decode("utf-8")
            elif ef == 2 and ew == 2:
                d_type = 0
                d_val = ""
                attrs: list[str] = []
                for df, dw, dv in iter_fields(buf, ev[0], ev[1]):
                    if df == 1 and dw == 0:
                        d_type = dv
                    elif df == 2 and dw == 2:
                        d_val = bytes(buf[dv[0] : dv[1]]).decode("utf-8")
                    elif df == 3 and dw == 2:
                        a_key = ""
                        has_bool = False
                        bool_val = True
                        has_int = False
                        int_val = 0
                        for af, aw, av in iter_fields(buf, dv[0], dv[1]):
                            if af == 1 and aw == 2:
                                a_key = bytes(buf[av[0] : av[1]]).decode("utf-8")
                            elif af == 2 and aw == 0:
                                has_bool = True
                                bool_val = bool(av)
                            elif af == 3 and aw == 0:
                                has_int = True
                                int_val = av
                        if a_key:
                            if has_bool and not bool_val:
                                continue
                            if has_int and int_val == 0:
                                continue
                            attrs.append(validate_code(a_key))
                domains.append((d_type, d_val, attrs))

        if not raw_code:
            continue
        code = validate_code(raw_code)
        for d_type, d_val, attrs in domains:
            item = (d_type, d_val)
            categories[code].append(item)
            for attr in dict.fromkeys(attrs):
                categories[f"{code}@{attr}"].append(item)

    return categories


def build_geosite_rule(items: list[tuple[int, str]]) -> dict | None:
    domains: set[str] = set()
    domain_suffixes: set[str] = set()
    domain_keywords: set[str] = set()
    domain_regexes: set[str] = set()

    for d_type, raw_val in items:
        if d_type == 0:  # Plain (keyword)
            val = raw_val.strip().lower()
            if val:
                domain_keywords.add(val)
        elif d_type == 1:  # Regex (preserve case sensitivity)
            if raw_val:
                domain_regexes.add(raw_val)
        elif d_type == 2:  # RootDomain (matches SagerNet/sing-geosite semantics)
            val = raw_val.strip().lower().rstrip(".")
            if not val:
                continue
            if val.startswith("."):
                clean = val.lstrip(".")
                if clean:
                    domain_suffixes.add("." + clean)
            else:
                if "." in val:
                    domains.add(val)
                domain_suffixes.add("." + val)
        elif d_type == 3:  # Full (exact domain)
            val = raw_val.strip().lower().rstrip(".")
            if val:
                domains.add(val)
        else:
            raise ValueError(f"Unknown Domain.Type enum value: {d_type}")

    rule: dict[str, list[str]] = {}
    if domains:
        rule["domain"] = sorted(domains)
    if domain_suffixes:
        rule["domain_suffix"] = sorted(domain_suffixes)
    if domain_keywords:
        rule["domain_keyword"] = sorted(domain_keywords)
    if domain_regexes:
        rule["domain_regex"] = sorted(domain_regexes)

    if not rule:
        return None
    return {"version": SRS_VERSION, "rules": [rule]}


def build_geoip_rule(cidrs: set[str], reverse_match: bool) -> dict:
    rule: dict = {"ip_cidr": sorted(cidrs)}
    if reverse_match:
        rule["invert"] = True
    return {"version": SRS_VERSION, "rules": [rule]}


def compile_one(json_path: Path, srs_path: Path) -> None:
    proc = subprocess.run(
        ["sing-box", "rule-set", "compile", "--output", str(srs_path), str(json_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"Failed to compile {json_path.parent.name}/{json_path.name}: {detail}")
    if not srs_path.is_file() or srs_path.stat().st_size <= 4:
        raise RuntimeError(f"Compiled file is empty or missing: {srs_path.parent.name}/{srs_path.name}")
    with srs_path.open("rb") as fh:
        if fh.read(3) != b"SRS":
            raise RuntimeError(f"Invalid SRS magic header: {srs_path.parent.name}/{srs_path.name}")


def verify_decompile(srs_path: Path, verify_dir: Path, kind: str) -> int:
    out_json = verify_dir / f"{kind}-{srs_path.stem}.json"
    proc = subprocess.run(
        ["sing-box", "rule-set", "decompile", "--output", str(out_json), str(srs_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"Failed to decompile {srs_path.parent.name}/{srs_path.name}: {detail}")

    data = json.loads(out_json.read_text(encoding="utf-8"))
    ver = data.get("version")
    rules = data.get("rules")
    if not isinstance(ver, int) or ver < 1:
        raise RuntimeError(f"Invalid decompiled version in {srs_path.parent.name}/{srs_path.name}: {ver!r}")
    if not isinstance(rules, list) or not rules:
        raise RuntimeError(f"Decompiled rules empty in {srs_path.parent.name}/{srs_path.name}")

    first_rule = rules[0]
    if kind == "geoip":
        if not first_rule.get("ip_cidr"):
            raise RuntimeError(f"Decompiled ip_cidr empty in {srs_path.parent.name}/{srs_path.name}")
    else:
        keys = ("domain", "domain_suffix", "domain_keyword", "domain_regex")
        if not any(first_rule.get(k) for k in keys):
            raise RuntimeError(f"Decompiled domain rules empty in {srs_path.parent.name}/{srs_path.name}")
    return ver


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--geoip", required=True, type=Path)
    parser.add_argument("--geosite", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    args = parser.parse_args()

    json_geoip_dir = args.work / "json" / "geoip"
    json_geosite_dir = args.work / "json" / "geosite"
    verify_dir = args.work / "verify"
    out_geoip_dir = args.out / "geoip"
    out_geosite_dir = args.out / "geosite"
    for d in (json_geoip_dir, json_geosite_dir, verify_dir, out_geoip_dir, out_geosite_dir):
        d.mkdir(parents=True, exist_ok=True)

    print("Parsing geoip.dat...")
    geoip_map = parse_geoip(args.geoip.read_bytes())
    print(f"Parsed {len(geoip_map)} geoip categories.")

    print("Parsing geosite.dat...")
    geosite_map = parse_geosite(args.geosite.read_bytes())
    print(f"Parsed {len(geosite_map)} geosite categories (including @attributes).")

    tasks: list[tuple[Path, Path]] = []

    geoip_count = 0
    for code in sorted(geoip_map):
        cidrs, reverse_match = geoip_map[code]
        payload = build_geoip_rule(cidrs, reverse_match)
        jp = json_geoip_dir / f"{code}.json"
        sp = out_geoip_dir / f"{code}.srs"
        jp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        tasks.append((jp, sp))
        geoip_count += 1

    geosite_count = 0
    for code in sorted(geosite_map):
        payload = build_geosite_rule(geosite_map[code])
        if payload is None:
            continue
        jp = json_geosite_dir / f"{code}.json"
        sp = out_geosite_dir / f"{code}.srs"
        jp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        tasks.append((jp, sp))
        geosite_count += 1

    workers = min(os.cpu_count() or 4, 8)
    print(f"Compiling {len(tasks)} rulesets (source version {SRS_VERSION}) with {workers} workers...")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(compile_one, jp, sp) for jp, sp in tasks]
        for fut in as_completed(futures):
            fut.result()

    if geoip_count < 100:
        raise RuntimeError(f"Abnormally low geoip count: {geoip_count}")
    if geosite_count < 500:
        raise RuntimeError(f"Abnormally low geosite count: {geosite_count}")

    cn_attr_files = list(out_geosite_dir.glob("*@cn.srs"))
    if len(cn_attr_files) < 10:
        raise RuntimeError(f"Abnormally low @cn attribute ruleset count: {len(cn_attr_files)}")

    versions_seen: set[int] = set()
    for name in REQUIRED_GEOIP:
        p = out_geoip_dir / name
        if not p.is_file():
            raise RuntimeError(f"Missing critical geoip ruleset: {name}")
        versions_seen.add(verify_decompile(p, verify_dir, "geoip"))

    for name in REQUIRED_GEOSITE:
        p = out_geosite_dir / name
        if not p.is_file():
            raise RuntimeError(f"Missing critical geosite ruleset: {name}")
        versions_seen.add(verify_decompile(p, verify_dir, "geosite"))

    sample_attr = out_geosite_dir / "google@cn.srs"
    if sample_attr.is_file():
        versions_seen.add(verify_decompile(sample_attr, verify_dir, "geosite"))

    ver_summary = ",".join(f"v{v}" for v in sorted(versions_seen))
    print(
        f"Verified build: {geoip_count} geoip + {geosite_count} geosite "
        f"(incl. {len(cn_attr_files)} @cn subsets) | decompile round-trip OK ({ver_summary})."
    )

    github_env = os.environ.get("GITHUB_ENV")
    if github_env:
        with open(github_env, "a", encoding="utf-8") as env_file:
            env_file.write(f"GEOIP_COUNT={geoip_count}\n")
            env_file.write(f"GEOSITE_COUNT={geosite_count}\n")
            env_file.write(f"SRS_VERSIONS={ver_summary}\n")

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"::error::{exc}", file=sys.stderr)
        raise SystemExit(1)
