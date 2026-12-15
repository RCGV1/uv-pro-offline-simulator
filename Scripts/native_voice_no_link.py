"""Stock voice initializer's no-SCO branch, after the last microphone connector."""

from native_voice_stream import PEER_TAG, _callsite


BRANCH = (
    (81, 0x2357a, (0xffff,), "noSource"),
    (135, 0x2357f, (1,), "port1"),
    (75, 0x23584, ("noSource", "port1"), None),
    (135, 0x23588, (0,), "port0"),
    (81, 0x2358b, ("port0",), "source0"),
    (75, 0x23591, ("source0", 0xffff), None),
)


class NativeVoiceNoLink:
    def __init__(self, machine):
        self.vm = machine
        self.handles = {}
        self.index = 0
        self.failed = False

    def try_call(self):
        m = self.vm
        if m.pc != 0x289 or m.frame_entry_words[-2:-1] != [0x23469]:
            return None
        top, _ = m.frame_stack[-1]
        pc = m.read(top - 1) << 16 | m.read(top - 2)
        if pc not in {step[1] for step in BRANCH}:
            return None
        cfg = m.read(0x8ae)
        if (self.failed or self.index >= len(BRANCH) or pc != BRANCH[self.index][1]
                or not cfg or (m.read(cfg + 1), m.read(cfg + 10)) != (0xffff, 0)):
            raise ValueError("unexpected no-link voice route or live link configuration")
        if not self.index:
            prior = m.hle_calls[-1]
            if (prior.get("voiceRouteBasis") != PEER_TAG or prior.get("guestReturnWord") != 0x23556
                    or not prior.get("originalFunctionReturned") or not prior.get("returnedNativeAL")):
                raise ValueError("no-link branch requires the completed stock microphone connection")
        selector, _, pattern, key = BRANCH[self.index]
        args = tuple(self.handles[x] if isinstance(x, str) else x for x in pattern)
        entry, actual = _callsite(m, selector, pc, args)
        n = m.native_controller
        start = n.cpu.steps
        self.failed = True
        n._call(entry, actual[0], ah=actual[1], max_steps=50000)
        value = n.cpu.reg["AL"]
        if (n.cpu.frame_stack or n.cpu._fault or key == "noSource" and value
                or selector == 75 and value):
            raise ValueError("unexpected original invalid-link source or transform")
        if key:
            self.handles[key] = value
        self.index += 1
        self.failed = False
        return dict(selector=selector, guestReturnWord=pc, nativeEntryWord=entry,
                    arguments=args, nativeInstructions=n.cpu.steps-start,
                    returnedNativeAL=value, originalFunctionReturned=True,
                    voiceRouteBasis="stock-voice-no-link", audioSamplesExchanged=False)
