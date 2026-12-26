"""Sync and normalize community Wappalyzer-format rules from enthec/webappanalyzer.

Custom overlay rules under data/rules/custom/ are NEVER modified by this script.
Usage:
    python -m scripts.sync_rules                      # fetch from GitHub tarball
    python -m scripts.sync_rules --local-dir /path    # read local repo clone
    python -m scripts.sync_rules --local-json file    # import local JSON file
"""
from __future__ import annotations

import argparse
import io
import json
import os
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

REPO_TARBALL_URL = "https://github.com/enthec/webappanalyzer/archive/refs/heads/main.tar.gz"
DEFAULT_RULES_DIR = Path(__file__).resolve().parents[1] / "data" / "rules"


def _atomic_write_json(target: Path, data: Any) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        dir=target.parent, mode="w", encoding="utf-8", delete=False, suffix=".tmp"
    ) as tmp:
        json.dump(data, tmp, ensure_ascii=False, indent=2)
        tmp_path = tmp.name
    os.replace(tmp_path, target)


def _normalize_tech_spec(spec: dict[str, Any], cat_map: dict[str, str]) -> dict[str, Any]:
    """Keep supported rule keys and normalize Wappalyzer category IDs to names."""
    kept_keys = (
        "cats", "categories", "headers", "cookies", "html", "meta", "scripts",
        "scriptSrc", "css", "js", "dom", "url", "network", "iframe", "dns",
        "robots", "certIssuer", "probe", "implies", "excludes",
    )
    out: dict[str, Any] = {}
    for key in kept_keys:
        if key in spec:
            out[key] = spec[key]
    if "cats" in out and "categories" not in out:
        out["categories"] = [
            cat_map.get(str(cid), f"Category {cid}") for cid in out.get("cats", [])
        ]
    return out


def parse_webappanalyzer_dir(repo_dir: Path) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    src_dir = repo_dir / "src"
    if not src_dir.exists():
        raise ValueError(f"Expected 'src/' directory inside {repo_dir}")

    cat_map: dict[str, str] = {}
    cat_file = src_dir / "categories.json"
    if cat_file.exists():
        raw_cats = json.loads(cat_file.read_text(encoding="utf-8"))
        for cid, info in raw_cats.items():
            if isinstance(info, dict) and info.get("name"):
                cat_map[str(cid)] = str(info["name"])

    tech_dir = src_dir / "technologies"
    if not tech_dir.exists():
        raise ValueError(f"Expected 'src/technologies/' inside {repo_dir}")

    technologies: dict[str, dict[str, Any]] = {}
    for path in sorted(tech_dir.glob("*.json")):
        chunk = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(chunk, dict):
            continue
        for name, spec in chunk.items():
            if isinstance(spec, dict) and str(name).strip():
                technologies[name] = _normalize_tech_spec(spec, cat_map)
    return cat_map, technologies


def parse_webappanalyzer_tarball(tar_bytes: bytes) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
            members = [m for m in tf.getmembers() if not m.name.startswith("/") and ".." not in m.name]
            tf.extractall(path=tmp_path, members=members, filter="data")
        roots = [p for p in tmp_path.iterdir() if p.is_dir()]
        if not roots:
            raise ValueError("Archive contained no root directory")
        return parse_webappanalyzer_dir(roots[0])


def sync_community_rules(
    rules_dir: Path = DEFAULT_RULES_DIR,
    local_dir: Path | None = None,
    local_json: Path | None = None,
    tarball_url: str = REPO_TARBALL_URL,
    timeout: float = 45.0,
) -> dict[str, Any]:
    community_dir = rules_dir / "community"
    community_dir.mkdir(parents=True, exist_ok=True)
    cat_map: dict[str, str] = {}

    if local_json is not None:
        raw = json.loads(local_json.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Local JSON catalog must be an object mapping tech name -> rule spec")
        technologies = {
            name: _normalize_tech_spec(spec, cat_map)
            for name, spec in raw.items()
            if isinstance(spec, dict) and str(name).strip()
        }
        source_label = f"local_json:{local_json.name}"
    elif local_dir is not None:
        cat_map, technologies = parse_webappanalyzer_dir(local_dir)
        source_label = f"local_dir:{local_dir.name}"
    else:
        with httpx.Client(follow_redirects=True, timeout=timeout) as client:
            resp = client.get(tarball_url)
            resp.raise_for_status()
        cat_map, technologies = parse_webappanalyzer_tarball(resp.content)
        source_label = tarball_url

    if not technologies:
        raise ValueError("Parsed zero technologies; refusing to overwrite existing community rules")

    if cat_map:
        _atomic_write_json(community_dir / "_categories.json", cat_map)
    _atomic_write_json(community_dir / "webappanalyzer.json", technologies)
    meta = {
        "source": source_label,
        "count": len(technologies),
        "categories_count": len(cat_map),
        "synced_at": datetime.now(timezone.utc).isoformat(),
    }
    _atomic_write_json(community_dir / "_sync_meta.json", meta)
    return meta


def main() -> None:
    parser = argparse.ArgumentParser(description="Sync community Wappalyzer-format rules")
    parser.add_argument("--rules-dir", type=Path, default=DEFAULT_RULES_DIR)
    parser.add_argument("--local-dir", type=Path, default=None)
    parser.add_argument("--local-json", type=Path, default=None)
    parser.add_argument("--url", type=str, default=REPO_TARBALL_URL)
    args = parser.parse_args()
    result = sync_community_rules(
        rules_dir=args.rules_dir,
        local_dir=args.local_dir,
        local_json=args.local_json,
        tarball_url=args.url,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
