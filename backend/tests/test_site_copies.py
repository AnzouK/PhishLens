"""The website uses the extension's own files (scripts/build_site.py
copies them into site/): a change in extension/lib/ that is not followed
by a rebuild of the site must fail here, not drift."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SITE, LIB = ROOT / "site", ROOT / "extension" / "lib"
COPIES = ("shared.js", "redact.js", "constants.js")


@pytest.mark.parametrize("name", COPIES)
def test_site_copy_is_the_extension_file(name):
    assert (SITE / name).read_bytes() == (LIB / name).read_bytes(), (
        f"site/{name} differs from extension/lib/{name}: run python3 scripts/build_site.py"
    )


@pytest.mark.parametrize("page", sorted(SITE.glob("**/index.html")), ids=lambda p: p.parent.name)
def test_home_pages_load_the_copies_before_the_form_script(page):
    html = page.read_text(encoding="utf-8")
    loaded = re.findall(r'<script src="(?:\.\./)?([\w.]+)\?v=(\w+)" defer>', html)
    names = [n for n, _ in loaded]
    # shared.js first (the other two read it), app.js last
    assert names[-4:] == ["shared.js", "constants.js", "redact.js", "app.js"]
    # every file comes from the site itself (script-src 'self'), with a hash
    assert all(v != "0" for _, v in loaded)


def test_the_form_has_no_list_of_file_types_of_its_own():
    app = (SITE / "app.js").read_text(encoding="utf-8")
    assert "window.PhishLensConstants" in app
    assert not re.search(r"""ATTACHMENT_EXTS\s*=\s*(new Set|\[)""", app)
    assert '"docx"' not in app and '"pdf"' not in app
    # the file picker's list is set by app.js from the same constants
    assert "accept=" not in (ROOT / "site-src" / "index.html").read_text(encoding="utf-8")
    assert "file.accept" in app


@pytest.mark.parametrize("script", sorted(SITE.glob("*.js")), ids=lambda p: p.name)
def test_site_scripts_build_no_html_from_strings(script):
    """Nodes are made with createElement, as in the extension (whose own
    files are checked by tests/extension/locales.test.js): a text from the
    server can then only become a text node."""
    for n, line in enumerate(script.read_text(encoding="utf-8").splitlines(), 1):
        assert not re.search(
            r"\.(?:innerHTML|outerHTML)\s*=|insertAdjacentHTML|document\.write", line
        ), f"site/{script.name}:{n} builds HTML from a string: {line.strip()}"
