"""Aho-Corasick automaton: a trie with failure links.

One left-to-right pass finds every occurrence of every pattern in
O(len(text) + matches), however many patterns there are. Building costs
O(total pattern length); add()/remove() only mark the automaton dirty and it
rebuilds lazily on the next iter() (rare by design).
"""

from __future__ import annotations

from collections import deque
from typing import Iterator


class AhoCorasick:
    """Multi-pattern exact matcher. iter(text) yields (end_index, value) for every hit."""

    __slots__ = ("_goto", "_own", "_fail", "_out", "_dirty", "_size")

    def __init__(self) -> None:
        self._goto: list[dict[str, int]] = [{}]   # trie edges per node
        self._own: list[list] = [[]]              # values of patterns ending exactly here
        self._fail: list[int] = [0]               # failure links
        self._out: list[tuple] = [()]             # own values + values reachable via failure
        self._dirty = False
        self._size = 0

    def __len__(self) -> int:
        return self._size

    def add(self, key: str, value) -> None:
        if not key:
            raise ValueError("empty pattern")
        goto, own, state = self._goto, self._own, 0
        for ch in key:
            nxt = goto[state].get(ch)
            if nxt is None:
                nxt = len(goto)
                goto[state][ch] = nxt
                goto.append({})
                own.append([])
            state = nxt
        own[state].append(value)
        self._size += 1
        self._dirty = True

    def remove(self, key: str, predicate=None) -> int:
        """Remove values stored under key (all of them, or those where predicate(v) is true)."""
        state = 0
        for ch in key:
            state = self._goto[state].get(ch)
            if state is None:
                return 0
        kept = [v for v in self._own[state] if predicate is not None and not predicate(v)]
        removed = len(self._own[state]) - len(kept)
        if removed:
            self._own[state] = kept
            self._size -= removed
            self._dirty = True
        return removed

    def build(self) -> None:
        goto, own = self._goto, self._own
        fail = [0] * len(goto)
        out: list[tuple] = [()] * len(goto)
        out[0] = tuple(own[0])
        queue = deque(goto[0].values())          # depth-1 nodes fail to the root
        while queue:
            state = queue.popleft()
            out[state] = tuple(own[state]) + out[fail[state]]
            for ch, nxt in goto[state].items():
                f = fail[state]
                while f and ch not in goto[f]:
                    f = fail[f]
                fail[nxt] = goto[f].get(ch, 0)
                queue.append(nxt)
        self._fail, self._out, self._dirty = fail, out, False

    def iter(self, text: str) -> Iterator[tuple[int, object]]:
        if self._dirty:
            self.build()
        goto, fail, out = self._goto, self._fail, self._out
        state = 0
        for i, ch in enumerate(text):
            nxt = goto[state].get(ch)
            while nxt is None and state:
                state = fail[state]
                nxt = goto[state].get(ch)
            state = nxt or 0
            if out[state]:
                for value in out[state]:
                    yield i, value
