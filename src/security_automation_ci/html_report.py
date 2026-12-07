"""Turn the small Markdown subset our reports use into one self-contained HTML page.

Only headings, bullet lists, paragraphs and pipe tables are supported, because that is all the
reports contain. Every piece of text is escaped, so a finding title cannot inject markup.
"""

from __future__ import annotations

import html
import re

_STYLE = (
    "body{font:15px/1.5 system-ui,sans-serif;max-width:70rem;margin:2rem auto;padding:0 1rem}"
    "table{border-collapse:collapse;margin:1rem 0;width:100%}"
    "td,th{border:1px solid #bbb;padding:.3rem .5rem;text-align:left;vertical-align:top}"
    "th{background:#eee}code{font-size:.9em}"
)


def _inline(text: str) -> str:
    escaped = html.escape(text)
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)


def _row(line: str, tag: str) -> str:
    cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
    return "<tr>" + "".join(f"<{tag}>{_inline(c)}</{tag}>" for c in cells) + "</tr>"


def to_html(markdown: str, title: str) -> str:
    out: list[str] = []
    table: list[str] = []
    in_list = False

    def close_blocks() -> None:
        nonlocal in_list
        if table:
            body = [_row(table[0], "th"), *(_row(line, "td") for line in table[2:])]
            out.append("<table>" + "".join(body) + "</table>")
            table.clear()
        if in_list:
            out.append("</ul>")
            in_list = False

    for line in markdown.splitlines():
        if line.startswith("|"):
            table.append(line)
            continue
        close_blocks()
        if heading := re.match(r"(#{1,3}) (.*)", line):
            level = len(heading[1])
            out.append(f"<h{level}>{_inline(heading[2])}</h{level}>")
        elif line.startswith("- "):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{_inline(line[2:])}</li>")
        elif line.strip():
            out.append(f"<p>{_inline(line)}</p>")
    close_blocks()
    page_title = html.escape(title)
    return (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{page_title}</title>'
        f"<style>{_STYLE}</style></head><body>{''.join(out)}</body></html>"
    )
