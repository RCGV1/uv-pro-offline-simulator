"""Decode the v147 VM's ordinary channel-bank objects from its EEPROM image."""

from struct import unpack_from

BANK_COUNT = 6
SLOT_COUNT = 30
SLOT_WORDS = 12
HEADER_WORDS = 10
BANK_WORDS = HEADER_WORDS + SLOT_COUNT * SLOT_WORDS

_DIRECTORY_START = 0x20
_DATA_START = 0x460
_BLOCK_BYTES = 32
_PAYLOAD_BYTES = _BLOCK_BYTES - 2


def _channel_bank(image, bank):
    if not 1 <= bank <= BANK_COUNT:
        raise ValueError(f"Supply a bank from 1 to {BANK_COUNT}")
    key = 69 + bank
    directory_offset = _DIRECTORY_START + 4 * key
    report = {"bank": bank, "key": key, "directoryOffset": directory_offset,
              "slotCapacity": SLOT_COUNT}
    if directory_offset + 4 > len(image):
        return {**report, "status": "directory-outside-image"}, []
    head, words = unpack_from(">HH", image, directory_offset)
    report.update(headBlock=head, declaredWords=words)
    if head == words == 0:
        return {**report, "status": "unallocated"}, []
    if words != BANK_WORDS:
        return {**report, "status": "unexpected-length"}, []

    block = head
    blocks = []
    for _ in range((BANK_WORDS * 2 + _PAYLOAD_BYTES - 1) // _PAYLOAD_BYTES):
        offset = block * _BLOCK_BYTES
        if block in blocks or offset < _DATA_START or offset + _BLOCK_BYTES > len(image):
            return {**report, "status": "invalid-chain", "problemBlock": block}, []
        blocks.append(block)
        block, = unpack_from(">H", image, offset)
    if block:
        return {**report, "status": "invalid-chain", "problemBlock": block}, []
    return {**report, "status": "available", "blockCount": len(blocks)}, blocks


def list_channel_banks(image):
    """Describe v147 keys 70–75 without inferring which channels are programmed."""
    return [_channel_bank(image, bank)[0] for bank in range(1, BANK_COUNT + 1)]


def read_channel_slot(image, bank, slot):
    """Read raw slot words and map each payload segment to its physical EEPROM offset."""
    if not 1 <= slot <= SLOT_COUNT:
        raise ValueError(f"Supply a slot from 1 to {SLOT_COUNT}")
    bank_report, blocks = _channel_bank(image, bank)
    word_offset = HEADER_WORDS + (slot - 1) * SLOT_WORDS
    report = {**bank_report, "slot": slot, "wordOffset": word_offset, "wordCount": SLOT_WORDS}
    if not blocks:
        return report

    segments = []
    data = bytearray()
    while len(data) < SLOT_WORDS * 2:
        block_index, within = divmod(word_offset * 2 + len(data), _PAYLOAD_BYTES)
        offset = blocks[block_index] * _BLOCK_BYTES + 2 + within
        length = min(_PAYLOAD_BYTES - within, SLOT_WORDS * 2 - len(data))
        chunk = image[offset:offset + length]
        segments.append({"offset": offset, "length": length, "hex": chunk.hex()})
        data.extend(chunk)
    return {**report, "segments": segments, "hex": data.hex(),
            "words": list(unpack_from(f">{SLOT_WORDS}H", data))}
