"""The texts that Limbo says in other words than the Go build did (LIM-82): testdata/parity/reworded.json.

Each entry is [Go's text, ours]. {1}, {2} ... stand for what differs each time, which can be a text of the list itself, and
never goes over the end of a line or of a JSON string. Besides, what Go wrote as "WHAT. Remedy: what to do" is two plain
sentences here (LIM-83). They are read in Go's output only, so a place where the Rust limbo still has Go's text is a difference.
rust/limbo/tests/common/mod.rs reads the same file in the same way.
"""
import functools
import json
import os
import re

LIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "testdata", "parity", "reworded.json")
NUMBER = re.compile(rb"\{\d\}")
REMEDY = re.compile(rb"\. Remedy: (.)")
# a line of `limbo doctor`, where Go put the remedy behind the reason without that word and without a capital letter
SKIPPED = re.compile(rb"(?m)^(  SKIPPED  .*?\. )([a-z])")


def _entries():
    with open(LIST, encoding="utf-8") as f:
        entries = json.load(f)
    # and each as it stands in a JSON document, and in one of Go's, with <, >, and & as \u00..
    in_json = [[json.dumps(text, ensure_ascii=False)[1:-1] for text in entry] for entry in entries]
    for c in "<>&":
        in_json += [[text.replace(c, "\\u%04x" % ord(c)) for text in entry] for entry in in_json if c in "".join(entry)]
    both = [(go.encode(), ours.encode()) for go, ours in entries + [e for e in in_json if e not in entries]]
    # the one that says the most first: one sentence can begin with another one
    return sorted(both, key=lambda e: -len(NUMBER.sub(b"", e[0])))


ENTRIES = _entries()


@functools.lru_cache(maxsize=None)
def _pattern(entries):
    """One pattern for these entries, and the group each begins with."""
    parts, first, group = [], [], 1
    for go, _ in entries:
        pieces = NUMBER.split(go)
        parts.append(b"(" + rb'((?:(?!",")[^\n])*?)'.join(re.escape(p) for p in pieces) + b")")
        first.append(group)
        group += len(pieces)
    return re.compile(b"|".join(parts)), first


def in_our_words(data):
    """Go's output (bytes) with every text of the list as Limbo says it now."""
    data = REMEDY.sub(lambda m: b". " + m.group(1).upper(), _with_the_list(data))
    return SKIPPED.sub(lambda m: m.group(1) + m.group(2).upper(), data)


def _with_the_list(data):
    entries = tuple(e for e in ENTRIES if all(piece in data for piece in NUMBER.split(e[0])))
    if not entries:
        return data
    pattern, first = _pattern(entries)

    def ours(m):
        i = next(i for i, group in enumerate(first) if m.group(group) is not None)
        go, now = entries[i]
        values = {n: _with_the_list(m.group(first[i] + 1 + k)) for k, n in enumerate(NUMBER.findall(go))}
        return NUMBER.sub(lambda n: values[n.group()], now)

    return pattern.sub(ours, data)