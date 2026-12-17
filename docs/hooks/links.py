"""Link a config key or a command named in a code span to its reference entry.

The data is docs/hooks/links.json, which `make docs` writes (internal/docgen/commands.go, LinksJSON): the
full config keys that one reference page documents, and the commands of the command reference. Nothing
here reads HTML.

A code span is linked when its whole text is a known full key, or when it starts with a known command
(`port49 revoke --list` links to `port49 revoke`). A bare word or a fragment is never linked. Nothing is
linked in a fenced code block, a heading, an admonition or tab title, an existing link, a multi-backtick
span, or an HTML tag. It does not guard indented code blocks, raw HTML blocks, setext headings or link text
with nested brackets; none occurs in the docs today.
"""

import json
import os
import posixpath
import re

_INDEX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "links.json")

_SPAN = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
# What a span inside must not be linked again: [text](url), [text][ref], <tag ...>, <https://...>.
_PROTECTED = re.compile(r"(`{2,}).+?\1|\[[^\]\n]*\]\([^)\n]*\)|\[[^\]\n]*\]\[[^\]\n]*\]|<[^>\n]+>")
_FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
_SKIP_LINE = re.compile(r"^\s*(#|!!!|\?\?\?|===|<!--|.*--8<--)")

_keys = {}
_commands = []  # longest name first
_commands_to = {}


def on_config(config):
    global _keys, _commands, _commands_to
    with open(_INDEX, encoding="utf-8") as f:
        index = json.load(f)
    _keys = index["keys"]
    _commands_to = index["commands"]
    _commands = sorted(_commands_to, key=len, reverse=True)
    return config


def _target(text):
    """The (path, anchor) text documents, or None."""
    if text in _keys:
        return _keys[text]
    for name in _commands:
        if text == name or text.startswith(name + " "):
            return _commands_to[name]
    return None


def _link_line(line, src_path):
    protected = [m.span() for m in _PROTECTED.finditer(line)]

    def sub(m):
        if any(a <= m.start() and m.end() <= b for a, b in protected):
            return m.group(0)
        target = _target(m.group(1))
        if target is None:
            return m.group(0)
        path, _, anchor = target.partition("#")
        # A key's own row on its page is not a link to itself.
        if path == src_path and re.match(r'^\|\s*(<a id="[^"]*"></a>)?' + re.escape(m.group(0)), line):
            return m.group(0)
        rel = posixpath.relpath(path, posixpath.dirname(src_path) or ".")
        return "[" + m.group(0) + "](" + rel + "#" + anchor + ")"

    return _SPAN.sub(sub, line)


def on_page_markdown(markdown, page, config, files):
    src_path = page.file.src_path.replace(os.sep, "/")
    out = []
    fence = None
    for line in markdown.split("\n"):
        m = _FENCE.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = None
            out.append(line)
            continue
        if m:
            fence = m.group(1)
            out.append(line)
            continue
        if _SKIP_LINE.match(line):
            out.append(line)
            continue
        out.append(_link_line(line, src_path))
    return "\n".join(out)
