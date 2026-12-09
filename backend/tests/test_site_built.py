"""site/ is built from site-src/ by scripts/build_site.py and both are
committed: a text changed in site-src/strings/ without a rebuild must
fail here, not ship a page that shows the name of a key."""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
STRINGS, SITE = ROOT / "site-src" / "strings", ROOT / "site"
LANGS = sorted(p.stem for p in STRINGS.glob("*.json"))


def built(lang: str) -> dict:
    """The object site/i18n/<lang>.js gives to the page's scripts."""
    text = (SITE / "i18n" / f"{lang}.js").read_text(encoding="utf-8")
    return json.loads(text[text.index("{") : text.rindex("}") + 1])


def test_every_language_is_built_and_nothing_else():
    assert LANGS and sorted(p.stem for p in (SITE / "i18n").glob("*.js")) == LANGS


@pytest.mark.parametrize("lang", LANGS)
def test_built_texts_are_the_source_texts(lang):
    source = json.loads((STRINGS / f"{lang}.json").read_text(encoding="utf-8"))
    wanted = {k: v for k, v in source.items() if k.startswith("js_")}
    data = built(lang)
    assert data["lang"] == lang
    missing = sorted(wanted.keys() - data["t"].keys())
    assert missing == [], f"site/i18n/{lang}.js lacks {missing}: run python3 scripts/build_site.py"
    assert data["t"] == wanted, f"site/i18n/{lang}.js is stale: run python3 scripts/build_site.py"
    # the language bar of every page offers every language
    assert sorted(data["langs"]) == LANGS and sorted(data["suggest"]) == LANGS


def test_every_text_the_form_script_asks_for_exists():
    app = (SITE / "app.js").read_text(encoding="utf-8")
    asked = set(re.findall(r"""\bt\(\s*["'](js_\w+)["']""", app))
    asked |= set(re.findall(r"""["'](js_\w+)["']""", app))
    assert len(asked) > 40
    assert sorted(asked - built("en")["t"].keys()) == []
