"""The seven translations of the privacy policy stay in step with PRIVACY.md.

CONTRIBUTING.md asks for the same change in site-src/legal/<lang>/ when
PRIVACY.md changes. A line added in English only went out once; this
fails when the date, the shape of the page or the line about attachment
names differ, and when the pages of the website (site/, built by
scripts/build_site.py and committed) were not rebuilt after such a change.
"""

import html
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LANGS = ("de", "es", "fr", "ha", "it", "nl", "pt")
MONTHS = {
    "en": "January February March April May June July August September October November December",
    "de": "Januar Februar März April Mai Juni Juli August September Oktober November Dezember",
    "es": "enero febrero marzo abril mayo junio julio agosto septiembre octubre noviembre diciembre",
    "fr": "janvier février mars avril mai juin juillet août septembre octobre novembre décembre",
    "ha": "Janairu Fabrairu Maris Afrilu Mayu Yuni Yuli Agusta Satumba Oktoba Nuwamba Disamba",
    "it": "gennaio febbraio marzo aprile maggio giugno luglio agosto settembre ottobre novembre dicembre",
    "nl": "januari februari maart april mei juni juli augustus september oktober november december",
    "pt": "janeiro fevereiro março abril maio junho julho agosto setembro outubro novembro dezembro",
}


def text(lang: str) -> str:
    path = (
        ROOT / "PRIVACY.md" if lang == "en" else ROOT / "site-src" / "legal" / lang / "PRIVACY.md"
    )
    return path.read_text(encoding="utf-8")


def updated(lang: str) -> tuple[int, int, int]:
    """The date of the "Last updated" line (the third line) as (year, month, day)."""
    line = text(lang).splitlines()[2]
    months = [m for m in MONTHS[lang].split() if re.search(rf"\b{m}\b", line)]
    assert len(months) == 1, f"{lang}: no month in {line!r}"
    day, year = re.search(r"\b(\d{1,2})\b", line), re.search(r"\b(20\d\d)\b", line)
    assert day and year, f"{lang}: no date in {line!r}"
    return int(year.group(1)), MONTHS[lang].split().index(months[0]) + 1, int(day.group(1))


def shape(lang: str) -> dict[str, int]:
    lines = text(lang).splitlines()
    return {
        "sections": sum(line.startswith("## ") for line in lines),
        "bullet points": sum(line.startswith("- ") for line in lines),
        "table rows": sum(line.startswith("| ") for line in lines),
    }


@pytest.mark.parametrize("lang", LANGS)
def test_translation_has_the_date_of_the_english_policy(lang):
    assert updated(lang) == updated("en"), (
        f"site-src/legal/{lang}/PRIVACY.md is not dated like PRIVACY.md"
    )


@pytest.mark.parametrize("lang", LANGS)
def test_translation_has_the_sections_points_and_rows_of_the_english_policy(lang):
    assert shape(lang) == shape("en")


@pytest.mark.parametrize("lang", ("en", *LANGS))
def test_the_line_about_attachment_names_is_in_every_language(lang):
    points = re.findall(r"^- .*(?:\n  .*)*", text(lang), flags=re.MULTILINE)
    about = [p for p in points if "`pdf.exe`" in p]
    assert len(about) == 1 and "Gmail" in about[0] and "`pdf`" in about[0]


def page(lang: str) -> str:
    """The privacy page of the website in one language, as committed."""
    path = ROOT / "site" / ("privacy.html" if lang == "en" else f"{lang}/privacy.html")
    return html.unescape(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("lang", ("en", *LANGS))
def test_the_built_page_has_the_date_of_its_source(lang):
    line = text(lang).splitlines()[2].strip().strip("*_")
    assert str(updated(lang)[0]) in line
    assert f"<p>{line}</p>" in page(lang), (
        f"the privacy page of the site ({lang}) is not dated like its source: "
        "run python3 scripts/build_site.py"
    )


@pytest.mark.parametrize("lang", ("en", *LANGS))
def test_the_built_page_has_the_line_about_attachment_names(lang):
    items = re.findall(r"<li>.*?</li>", page(lang), flags=re.DOTALL)
    about = [i for i in items if "<code>pdf.exe</code>" in i]
    assert len(about) == 1, f"site ({lang}): run python3 scripts/build_site.py"
    assert "Gmail" in about[0] and "<code>pdf</code>" in about[0]
    # Word for word the point of the source, markup aside.
    points = re.findall(r"^- .*(?:\n  .*)*", text(lang), flags=re.MULTILINE)
    source = next(p for p in points if "`pdf.exe`" in p)
    plain = " ".join(source[2:].replace("`", "").replace("**", "").split())
    assert " ".join(re.sub(r"<[^>]+>", "", about[0]).split()) == plain


def test_every_language_has_its_built_privacy_page():
    built = sorted(p.parent.name for p in (ROOT / "site").glob("*/privacy.html"))
    assert built == sorted(LANGS) and (ROOT / "site" / "privacy.html").is_file()


def test_a_translation_left_behind_would_be_seen(monkeypatch, tmp_path):
    """The checks above read the real files; this one shows they bite."""
    stale = tmp_path / "site-src" / "legal" / "fr"
    stale.mkdir(parents=True)
    old = text("fr").replace("10 décembre 2026", "24 novembre 2026")
    old = "\n".join(line for line in old.splitlines() if "pdf.exe" not in line)
    (stale / "PRIVACY.md").write_text(old, encoding="utf-8")
    (tmp_path / "PRIVACY.md").write_text(text("en"), encoding="utf-8")
    monkeypatch.setitem(globals(), "ROOT", tmp_path)
    assert updated("fr") != updated("en")
    assert shape("fr") != shape("en") or "`pdf.exe`" not in text("fr")
