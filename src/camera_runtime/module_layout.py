"""Offline module-layout constraints; no allocator, USB or device writes.

A declared arena is planning input, not proof of native memory ownership.
Hardware allocation, mappings, cache maintenance and callback quiescence
require their own platform implementation. Unlisted gaps are never arenas.
"""
from dataclasses import dataclass

LIMIT = 1 << 64
KINDS = frozenset({'code', 'state', 'trace', 'images'})


def _extent(start, size):
    if type(start) is not int or type(size) is not int or start < 0 or size <= 0 or start + size > LIMIT:
        raise ValueError('Invalid address extent')
    return start, start + size


def _overlap(a, b):
    return a[0] < b[1] and b[0] < a[1]


@dataclass(frozen=True)
class Arena:
    name: str
    space: str
    start: int
    size: int
    owner: str
    kinds: frozenset
    source_reference: str
    accepts_new_modules: bool = False

    def __post_init__(self):
        _extent(self.start, self.size)
        if not self.name or not self.space or not self.owner or not self.source_reference:
            raise ValueError('Arena identity, owner and source reference required')
        if not self.kinds or not self.kinds <= KINDS:
            raise ValueError('Unknown arena purpose')
        if self.accepts_new_modules and 'code' in self.kinds and len(self.kinds) != 1:
            raise ValueError('New executable code requires a separate code arena')


@dataclass(frozen=True)
class Placement:
    module: str
    arena: str
    offset: int
    size: int
    kind: str
    alignment: int = 4
    existing: bool = False


class Layout:
    """Validate an explicit complete plan; never search for or pack gaps."""
    def __init__(self, arenas):
        self.arenas = {}
        self.placements = []
        for arena in arenas:
            if arena.name in self.arenas:
                raise ValueError('Duplicate arena name')
            span = _extent(arena.start, arena.size)
            for previous in self.arenas.values():
                if previous.space == arena.space and _overlap(span, _extent(previous.start, previous.size)):
                    raise ValueError('Declared arenas overlap')
            self.arenas[arena.name] = arena

    def add(self, placement):
        if placement.arena not in self.arenas:
            raise ValueError('Unknown arena; unused addresses are not allocation authority')
        arena = self.arenas[placement.arena]
        if not placement.module or placement.kind not in arena.kinds:
            raise ValueError('Module purpose does not match arena')
        if not placement.existing and not arena.accepts_new_modules:
            raise ValueError('Arena is inventoried and locked against new modules')
        if placement.existing and placement.module != arena.owner:
            raise ValueError('Existing placement must name the inventoried owner')
        alignment = placement.alignment
        if type(alignment) is not int or alignment < 1 or alignment & (alignment - 1):
            raise ValueError('Power-of-two alignment required')
        lo, hi = _extent(placement.offset, placement.size)
        absolute = _extent(arena.start + lo, placement.size)
        if hi > arena.size or absolute[0] % alignment:
            raise ValueError('Placement exceeds its arena or alignment')
        for previous in self.placements:
            old_arena = self.arenas[previous.arena]
            old_span = _extent(old_arena.start + previous.offset, previous.size)
            if old_arena.space == arena.space and _overlap(absolute, old_span):
                raise ValueError('Module placements overlap')
        self.placements.append(placement)
        return placement

    def usage(self):
        result = {}
        for name, arena in self.arenas.items():
            used = sum(p.size for p in self.placements if p.arena == name)
            result[name] = dict(owner=arena.owner,space=arena.space,bytes=arena.size,
                used_bytes=used,remaining_bytes=arena.size-used,
                accepts_new_modules=arena.accepts_new_modules,
                source_reference=arena.source_reference)
        return result
