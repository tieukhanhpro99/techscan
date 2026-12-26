import io
import json
import shutil
import tarfile
from pathlib import Path

from app.scanner.tier5_rules import RuleEngine
from scripts.sync_rules import parse_webappanalyzer_tarball, sync_community_rules


def _make_sample_tarball() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        files = {
            "webappanalyzer-main/src/categories.json": json.dumps({"12": {"name": "JavaScript frameworks"}}),
            "webappanalyzer-main/src/technologies/r.json": json.dumps({
                "RemixDemo": {"cats": [12], "html": ["__remixDemo"]},
                "Stripe": {"cats": [41], "scriptSrc": ["example-community-stripe\\.js"]},
            }),
        }
        for name, content in files.items():
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(name=name)
            info.size = len(raw)
            tf.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


def test_parse_tarball_and_preserve_custom_overlay(tmp_path: Path):
    cats, techs = parse_webappanalyzer_tarball(_make_sample_tarball())
    assert cats["12"] == "JavaScript frameworks"
    assert techs["RemixDemo"]["categories"] == ["JavaScript frameworks"]

    rules_copy = tmp_path / "rules"
    shutil.copytree(Path("data/rules"), rules_copy)
    custom_before = (rules_copy / "custom" / "overlay.json").read_text(encoding="utf-8")

    local_repo = tmp_path / "repo"
    (local_repo / "src" / "technologies").mkdir(parents=True)
    (local_repo / "src" / "categories.json").write_text(json.dumps({"12": {"name": "JavaScript frameworks"}}))
    (local_repo / "src" / "technologies" / "t.json").write_text(
        json.dumps({"CommunityOnlyTech": {"cats": [12], "html": ["community-only"]}})
    )

    meta = sync_community_rules(rules_dir=rules_copy, local_dir=local_repo)
    assert meta["count"] == 1
    assert (rules_copy / "custom" / "overlay.json").read_text(encoding="utf-8") == custom_before

    engine = RuleEngine()
    engine.load(rules_copy)
    assert "CommunityOnlyTech" in engine.rules
    assert "VNPay" in engine.rules
    assert "MoMo" in engine.rules
