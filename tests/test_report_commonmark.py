"""Verify the report's escaping by rendering it through a real CommonMark parser.

The report places every untrusted value inline (after ``# ``, ``- ``, ``### ``, ``**`` or
inside a table cell), so the test feeds hostile values through the actual report builder
and asserts that, once rendered, they add no structural Markdown: no link, image, heading,
rule, blockquote, list item, or extra table cell beyond what a benign value produces.

Uses markdown-it-py (dev dependency only) with the CommonMark preset plus GFM tables. The
CommonMark preset does not autolink bare URLs, matching how the report is read.
"""

from datetime import UTC, datetime
from html.parser import HTMLParser
from types import SimpleNamespace

import pytest
from markdown_it import MarkdownIt

from pentest_state.rules.matcher import EvidenceRef, Finding
from pentest_state.services.report import build_markdown
from pentest_state.storage.registry import EngagementInfo, ScopeItem

MD = MarkdownIt("commonmark").enable("table")

# Each of these, placed in an untrusted field, must not break out into a new construct.
PAYLOADS = [
    "x\n# h",  # heading
    "x\n---",  # thematic break (rule)
    "x\n> q",  # blockquote
    "x\n- i",  # list item
    "x\n1. x",  # ordered list item
    "[ref]: http://evil",  # reference-link definition
    "<http://evil>",  # autolink
    "![x](http://evil/p.png)",  # image
    "http://evil",  # bare URL
    "a | b",  # pipe inside a table cell
    "`lead",  # value that starts with a backtick
    "trail`",  # value that ends with a backtick
]

STRUCTURAL = {
    "a",
    "img",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "blockquote",
    "ul",
    "ol",
    "li",
    "table",
    "thead",
    "tbody",
    "tr",
    "th",
    "td",
}


class _Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.counts: dict[str, int] = {}
        self.hrefs: list[str] = []
        self.img_srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._count(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._count(tag, attrs)

    def _count(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.counts[tag] = self.counts.get(tag, 0) + 1
        for name, value in attrs:
            if tag == "a" and name == "href" and value:
                self.hrefs.append(value)
            if tag == "img" and name == "src" and value:
                self.img_srcs.append(value)


def _render(value: str) -> _Tags:
    """Build a full report with `value` in every untrusted field, render it, and parse."""
    engagement = EngagementInfo(
        slug="lab",
        name=value,
        created_at=datetime.now(UTC),
        scope=[ScopeItem(kind="cidr", value=value)],
    )
    finding = Finding(
        rule_id="r",
        title=value,
        scope="host",
        kind="weakness",
        severity="medium",
        entity_type="host",
        entity_id=1,
        entity_label=value,
        advice=value,
        command=None,
        evidence=[EvidenceRef(sha256="a" * 64, locator=value, fact_key="smb.x")],
        references=[value],
    )
    waived = [(finding, "not_applicable", value)]
    credential = SimpleNamespace(
        username=value,
        domain_name=None,
        secret_type=SimpleNamespace(value="password"),
        secret="s3cret",
        validations=[],
    )
    markdown = build_markdown("lab", engagement, [finding], waived, [credential])
    parser = _Tags()
    parser.feed(MD.render(markdown))
    return parser


def _structural_counts(tags: _Tags) -> dict[str, int]:
    return {name: tags.counts.get(name, 0) for name in STRUCTURAL}


# A benign value runs through the same wrappers, giving the report's own structure.
BASELINE = _structural_counts(_render("SAFEVALUE"))


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_adds_no_markdown_structure(payload: str) -> None:
    tags = _render(payload)
    # The hostile value creates no structural element the benign value did not.
    assert _structural_counts(tags) == BASELINE, payload
    # No link or image points at the injected target.
    assert all("evil" not in href for href in tags.hrefs), tags.hrefs
    assert tags.img_srcs == [], tags.img_srcs
    # The only links are the report's own evidence links, back to this engagement.
    assert all(href.startswith("/api/engagements/lab/evidence/") for href in tags.hrefs)


def test_baseline_has_the_reports_own_structure() -> None:
    # Sanity: the benign report really does contain the structure we diff against,
    # so the invariance check above is meaningful (it is not comparing empty to empty).
    assert BASELINE["h1"] >= 1  # the title
    assert BASELINE["h2"] >= 1  # section headings
    assert BASELINE["li"] >= 1  # finding bullets
    assert BASELINE["table"] >= 1  # the credentials table
    assert BASELINE["a"] >= 1  # the evidence link
