"""Read-only descriptors reached by the reference ROM's HCI event encoder."""
from native_xap_execution import ConstantAlias


def event_format_aliases(data, existing):
    # 70e5b indexes 87 pointers. 70ecd advances each descriptor until the
    # three-bit format is 5. Preserve existing aliases to the same words.
    mapped = {row.cpu_start + i: row.artifact_start + i
              for row in existing for i in range(row.count)}
    needed = set()
    for address in range(0x7cb5, 0x7d0c):
        pointer = data.read(address)
        if not pointer:
            continue
        if not 0x1d6e <= pointer < 0x1efb:
            raise ValueError("HCI event format pointer outside the pinned descriptor bank")
        for word in range(pointer, min(pointer + 16, 0x1efb)):
            artifact = word + 0x4000
            if word not in mapped:
                needed.add(word)
            elif mapped[word] != artifact:
                raise ValueError("HCI format overlaps a different constant alias")
            if (data.read(artifact) >> 8) & 7 == 5:
                break
        else:
            raise ValueError("HCI event format descriptor lacks a bounded terminator")
    groups = []
    for word in sorted(needed):
        if groups and groups[-1][1] == word:
            groups[-1] = (groups[-1][0], word + 1)
        else:
            groups.append((word, word + 1))
    return tuple(ConstantAlias(lo + 0x4000, lo, hi - lo, "Pinned HCI event encoder format descriptor")
                 for lo, hi in groups)
