"""The build-vulnerability-collector skill cites only sources it lists (its SOURCES.md rule).

SOURCES.md: "Every claim in SKILL.md cites an ID from this file." This test is that rule, so a claim
whose source was never added, or a renamed ID, fails CI instead of reading as evidence.
"""

import re
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1] / "skills" / "build-vulnerability-collector"
CITATION = re.compile(r"\[([A-Z][A-Za-z0-9, \u2013-]*)\]")
TOKEN = re.compile(r"[A-Z][A-Za-z0-9-]*")


def _declared() -> set[str]:
    return set(re.findall(r"^\| ([A-Za-z0-9-]+) \|", (SKILL_DIR / "SOURCES.md").read_text(encoding="utf-8"), re.M))


def _cited(text: str) -> set[str]:
    out: set[str] = set()
    for group in CITATION.findall(text):
        for part in (p.strip() for p in group.split(",")):
            if "\u2013" in part:  # a range such as R11\u2013R14
                first, last = part.split("\u2013")
                prefix = re.match(r"[A-Za-z]+", first).group(0)
                out.update(f"{prefix}{n}" for n in range(int(first[len(prefix):]), int(last[len(prefix):]) + 1))
            elif TOKEN.fullmatch(part):
                out.add(part)
    return out


def test_every_citation_in_the_skill_resolves():
    cited = _cited((SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")) | _cited((SKILL_DIR / "scorecard.md").read_text(encoding="utf-8"))
    missing = sorted(cited - _declared())
    assert not missing, f"cited but not in SOURCES.md: {missing}"


def test_the_checker_sees_a_missing_id():
    assert _cited("as shown [A1, QLr3, R11\u2013R12]") == {"A1", "QLr3", "R11", "R12"}
    assert "ZZ9" in _cited("[ZZ9]") - _declared()
