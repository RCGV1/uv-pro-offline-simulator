"""Offline inputs for the original SDK19.9 channel-0 RX ADC balance search."""
from native_xap_execution import NativeExecutionError
from native_rx_metric import NativeRXMetric


_ROOT = (0x239c4, 0x2d3fc, 0x2d3d0, 0x2033e)
_INITIAL = frozenset((0xf000, 0xf001, 0xf00b, 0xf01d, 0xf035, 0xf106, 0xf223))
_OUTPUT = {
    0xf0f7: 0x2213e, 0xf12a: 0x20b7f, 0xf129: 0x20b76, 0xf225: 0x1fc9d,
    0xf237: 0x20ba2, 0xf226: 0x1fca0, 0xf12c: 0x1fca3, 0xf231: 0x1fcb8,
    0xf24c: 0x20b96, 0xf23a: 0x20b93, 0xf0c4: 0x20c7c, 0xf01b: 0x20b0d,
    0xf018: 0x20b16, 0xf01a: 0x20b0a, 0xf021: 0x20b10,
}
_STORE_ONLY = frozenset((0xf024, 0xf127, 0xf128, 0xf224))

# Only instructions on the initial (AL=0) route through the first trim commit.
_READ = {
    0x21155: 0xf02a, 0x2115c: 0xf02a, 0x203ab: 0xf023, 0x203ae: 0xf995,
    0x203b7: 0xf023, 0x203bc: 0xf023, 0x203c2: 0xf00b, 0x203c5: 0xf001,
    0x203c8: 0xf804, 0x203cb: 0xf106, 0x203ce: 0xf0f7, 0x203d1: 0xf12a,
    0x203d4: 0xf129, 0x203d7: 0xf225, 0x203da: 0xf237, 0x203dd: 0xf226,
    0x203e0: 0xf12c, 0x203e3: 0xf231, 0x203e6: 0xf222, 0x203e9: 0xf035,
    0x203ec: 0xf24c, 0x203ef: 0xf23a, 0x203f2: 0xf000, 0x1fdfc: 0xf032,
    0x1fdfe: 0xf031, 0x1fe02: 0xf034, 0x1fe04: 0xf033, 0x1fe0e: 0xf112,
    0x1fe11: 0xf111, 0x203f9: 0xf09f, 0x203fc: 0xf09c, 0x203ff: 0xf0c4,
    0x73e06: 0xf010, 0x73e11: 0xf012, 0x73e1f: 0xf00b, 0x73e25: 0xf01f,
    0x1ffaa: 0xf129, 0x137ef: 0xf992, 0x137f5: 0xf993, 0x1ffb6: 0xf994,
    0x3fd08: 0xf010, 0x3fd0c: 0xf015, 0x1ffcc: 0xf00f, 0x2041b: 0xf222,
    0x20421: 0xf226, 0x20426: 0xf035, 0x2042b: 0xf111, 0x20430: 0xf23a,
    0x20435: 0xf032, 0x1fe6b: 0xf032, 0x1fe76: 0xf032, 0x2043d: 0xf032,
    0x204a1: 0xf804, 0x204a7: 0xf112, 0x204ac: 0xf023, 0x204b2: 0xf023,
    0x204b7: 0xf01d, 0x204c0: 0xf01b, 0x204c3: 0xf031, 0x204c8: 0xf01b,
    0x204cd: 0xf12c, 0x204d2: 0xf032, 0x204d5: 0xf032, 0x204db: 0xf01d,
    0x204e1: 0xf01b, 0x204e6: 0xf01b, 0x204eb: 0xf01d, 0x204f7: 0xf018,
    0x21295: 0xf02c, 0x212b6: 0xf02a, 0x212bb: 0xf02c, 0x212e1: 0xf02a,
    0x212e8: 0xf02c, 0x212ff: 0xf02c, 0x2130b: 0xf02c, 0x2051b: 0xf018,
}
_WRITE = {
    0x203b2: 0xf995, 0x203ba: 0xf023, 0x203c0: 0xf023, 0x1fe09: 0xf034,
    0x1fe0c: 0xf033, 0x20403: 0xf0c4, 0x20405: 0xf09c, 0x73e03: 0xf0f7,
    0x73e0b: 0xf010, 0x73e0e: 0xf015, 0x73e16: 0xf012, 0x73e19: 0xf014,
    0x73e1c: 0xf024, 0x73e23: 0xf00b, 0x73e2b: 0xf01f, 0x2000a: 0xf128,
    0x2000c: 0xf127, 0x2041f: 0xf222, 0x20424: 0xf226, 0x20429: 0xf035,
    0x2042e: 0xf111, 0x20433: 0xf23a, 0x20438: 0xf032, 0x1fe6f: 0xf032,
    0x1fe7c: 0xf032, 0x20441: 0xf032, 0x204a5: 0xf804, 0x204aa: 0xf112,
    0x204b0: 0xf023, 0x204b5: 0xf023, 0x204bb: 0xf01d, 0x204c6: 0xf031,
    0x204cb: 0xf01b, 0x204d0: 0xf12c, 0x204d9: 0xf032, 0x204df: 0xf01d,
    0x204e4: 0xf01b, 0x204e9: 0xf01b, 0x204f1: 0xf01d, 0x204fe: 0xf018,
    0x211e9: 0xf02a, 0x212b9: 0xf02a, 0x212e4: 0xf02a, 0x2130d: 0xf02a,
    0x20522: 0xf018,
}

# The two F01A searches reuse selector 3 in continuous mode. F01D[11:8]
# selects the sweep; F01A[10:8] and [14:12] are its respective trim fields.
_POST_READ = {
    0x20524: 0xf01d, 0x2052a: 0xf01b, 0x2052f: 0xf01b, 0x20539: 0xf01d,
    0x20545: 0xf01a, 0x20562: 0xf01a, 0x2056e: 0xf01d, 0x20574: 0xf01b,
    0x20579: 0xf01b, 0x20583: 0xf01d, 0x2058f: 0xf01a, 0x205ac: 0xf01a,
    0x205b8: 0xf01d, 0x205be: 0xf01b, 0x205c3: 0xf032, 0x205cc: 0xf01a,
    0x205d2: 0xf01b, 0x205d8: 0xf01d,
    0x21221: 0xf02a, 0x21317: 0xf02c, 0x21323: 0xf02c,
}
_POST_WRITE = {
    0x20528: 0xf01d, 0x2052d: 0xf01b, 0x20532: 0xf01b, 0x2053f: 0xf01d,
    0x2054c: 0xf01a, 0x20569: 0xf01a, 0x20572: 0xf01d, 0x20577: 0xf01b,
    0x2057c: 0xf01b, 0x20589: 0xf01d, 0x20596: 0xf01a, 0x205b3: 0xf01a,
    0x205bc: 0xf01d, 0x205c1: 0xf01b, 0x205c7: 0xf032, 0x205d0: 0xf01a,
    0x205d6: 0xf01b, 0x205dc: 0xf01d,
    0x211e9: 0xf02a, 0x21224: 0xf02a, 0x21166: 0xf02a,
}
_POST_SUFFIX = {
    0x211e9: (0x2120c, 0x211c3), 0x21221: (0x2120c,), 0x21224: (0x2120c,),
    0x21166: (0x2115f,), 0x21317: (0x21314,), 0x21323: (0x21314,),
}

# 211eb selects the peripheral through the ROM pointer table at 1740.
# Its first external store is the caller's operand, not an ADC result.
_WINDOW = {
    0x211fb: (0xf02b, (0x211eb,)), 0x211e9: (0xf02a, (0x211eb, 0x211c3)),
    0x211ff: (0xf02a, (0x211eb,)), 0x21201: (0xf02a, (0x211eb,)),
    0x2060f: (0xf021, ()), 0x20613: (0xf021, ()),
    0x20632: (0xf021, ()), 0x20636: (0xf021, ()),
}

# Stock straight-line reconfiguration after the receiver counter is disabled.
# Pairs specify only the bits that the guest instructions may change.
_RECONFIG = (
    (0x2063b, 0x2063f, 0xf01d, 0x0f00), (0x20641, 0x20644, 0xf01a, 3),
    (0x20646, 0x20649, 0xf01b, 7), (0x2064b, 0x20656, 0xf032, 0x0200),
    (0x20658, 0x2065c, 0xf032, 0x0200), (0x2065e, 0x20661, 0xf12c, 8),
    (0x20663, 0x2066d, 0xf01b, 0x0040), (0x2066f, 0x20676, 0xf031, 2),
    (0x20678, 0x2067b, 0xf112, 2), (0x20680, 0x20683, 0xf112, 2),
    (0x20685, 0x20688, 0xf112, 1), (0x2068a, 0x2068e, 0xf09f, 3),
    (0x20690, 0x20694, 0xf031, 0x0400), (0x20696, 0x20699, 0xf032, 4),
    (0x2069b, 0x206a1, 0xf01f, 0x7000), (0x206a3, 0x206a6, 0xf023, 1),
    (0x206a8, 0x206ac, 0xf031, 0x6000),
    (0x206b1, 0x206b5, 0xf00c, 7), (0x206b7, 0x206ba, 0xf023, 4),
    (0x206bc, 0x206c0, 0xf023, 0x0200), (0x206c5, 0x206c9, 0xf106, 0x0fff),
    (0x206cf, 0x206d7, 0xf00b, 0x00f0), (0x206d9, 0x206dc, 0xf00c, 0x0070),
    (0x206e2, 0x206e6, 0xf032, 0x0080), (0x206eb, 0x206ef, 0xf031, 0x1b00),
    (0x206fd, 0x20701, 0xf00b, 7), (0x20723, 0x20727, 0xf00b, 7),
    (0x20729, 0x2072c, 0xf00c, 7),
    (0x2073f, 0x20742, 0xf12c, 8), (0x20744, 0x20747, 0xf12c, 8),
    (0x2074d, 0x20752, 0xf00b, 0x00f0), (0x20754, 0x20757, 0xf00c, 0x0070),
    (0x2075c, 0x20760, 0xf023, 0x0200), (0x20762, 0x2076d, 0xf106, 0x0fff),
    (0x20773, 0x20777, 0xf231, 0x0400), (0x20779, 0x2077d, 0xf231, 0x00c0),
    (0x2077f, 0x20782, 0xf231, 0x0038), (0x20784, 0x20788, 0xf24c, 0xf000),
    (0x2078a, 0x20795, 0xf225, 15), (0x20797, 0x2079a, 0xf225, 0x0010),
    (0x207a0, 0x207a4, 0xf01b, 0x0080), (0x207a6, 0x207a9, 0xf226, 0x0010),
    (0x207ab, 0x207b4, 0xf231, 0x0300), (0x207bc, 0x207c0, 0xf00a, 0x3f3f),
    (0x20833, 0x20837, 0xf00a, 63), (0x2085f, 0x20863, 0xf00a, 63),
    (0x2088b, 0x20892, 0xf00a, 0x3f00), (0x208bb, 0x208c2, 0xf00a, 0x3f00),
    (0x208cd, 0x208d6, 0xf231, 0x0300), (0x208de, 0x208e1, 0xf00d, 31),
    (0x20912, 0x20918, 0xf00d, 31), (0x20949, 0x2094d, 0xf00d, 31),
    (0x20976, 0x2097a, 0xf00d, 31), (0x20980, 0x20984, 0xf01d, 0x6000),
    (0x20989, 0x2098d, 0xf032, 0x0080), (0x2098f, 0x20993, 0xf031, 0x5f00),
    (0x20995, 0x20998, 0xf112, 1), (0x209bc, 0x209c2, 0xf01f, 0x7000),
    (0x209c4, 0x209c8, 0xf032, 0x0100), (0x209ca, 0x209cf, 0xf031, 0x00d8),
    (0x200dc, 0x200df, 0xf031, 0x20), (0x200e7, 0x200ee, 0xf01f, 0x03f0),
    (0x200f0, 0x200f4, 0xf01c, 0x3f00), (0x200f8, 0x200ff, 0xf01c, 0x3f00),
    (0x20101, 0x20104, 0xf12c, 0x10), (0x20106, 0x20109, 0xf12c, 0x10),
    (0x20120, 0x20123, 0xf031, 0x20), (0x209f9, 0x20a00, 0xf01c, 0x3f00),
    (0x20a02, 0x20a05, 0xf031, 4), (0x20a0d, 0x20a10, 0xf022, 63),
    (0x20a12, 0x20a15, 0xf12c, 4), (0x20a17, 0x20a1a, 0xf12c, 4),
    (0x20a1d, 0x20a21, 0xf022, 63), (0x20a2a, 0x20a34, 0xf022, 63),
    (0x20a39, 0x20a3c, 0xf031, 4), (0x20a3e, 0x20a41, 0xf112, 2),
    (0x20a4a, 0x20a55, 0xf00b, 0x00f0), (0x20a96, 0x20a9a, 0xf995, 0x0200),
)
_RECONFIG_READ = {r: (w, a) for r, w, a, _ in _RECONFIG}
_RECONFIG_WRITE = {w: (a, mask) for _, w, a, mask in _RECONFIG}
_CONFIG_RAM = {0x206cd: (0xf001, 0xe672), 0x206e0: (0xf000, 0xe671),
               0x2074b: (0xf001, 0xe675), 0x20771: (0xf0f7, 0xe677), 0x2079e: (0xf224, 0xe67a)}
_CONFIG_RAM[0x208cb] = (0xf0f7, 0xe678)
_CONFIG_CONST = {0x206c3: (0xf0f7, 0), 0x2075a: (0xf000, 1), 0x207ef: (0xf000, 1),
                 0x20910: (0xf000, 1), 0x20987: (0xf000, 0), 0x200e5: (0xf223, 15),
                 0x20a0b: (0xf223, 15)}
_CONFIG_STACK = {0x207c9: (0xf000, 0x3d), 0x207cf: (0xf231, 0x27), 0x207d2: (0xf231, 0x41)}
_CONFIG_STACK.update({0x207f2: (0xf00a, 0x44), 0x20840: (0xf231, 0x27), 0x20843: (0xf231, 0x41),
                      0x2089b: (0xf231, 0x27), 0x2089e: (0xf231, 0x41), 0x208ea: (0xf000, 0x37),
                      0x208f0: (0xf231, 0x2a), 0x208f3: (0xf231, 0x3a), 0x20956: (0xf231, 0x2a),
                      0x20959: (0xf231, 0x3a), 0x2099b: (0xf09f, 0x5e), 0x2011e: (0xf223, 0),
                      0x20a44: (0xf0c4, 0x5b), 0x20a8e: (0xf09c, 0x5d), 0x20a9d: (0xf023, 0x5c)})
_CONFIG_STACK.update({0x20a58 + 3*i: (addr, 0x70-i) for i, addr in enumerate((
    0xf001, 0xf804, 0xf106, 0xf0f7, 0xf12a, 0xf129, 0xf225, 0xf237, 0xf226,
    0xf12c, 0xf231, 0xf222, 0xf035, 0xf24c, 0xf23a, 0xf000))})
_GAIN_BACKOFF = {0x207e9: (0xf000, 0x2d), 0x2090a: (0xf000, 0x2e)}
_RESTORE_BLOCK = {0x1fe19: (0xf032, 3), 0x1fe1b: (0xf031, 2), 0x1fe1f: (0xf034, 1),
                  0x1fe21: (0xf033, 0), 0x1fe24: (0xf112, 4), 0x1fe27: (0xf111, 5)}
_RECONFIG_STORES = {**_CONFIG_RAM, **_CONFIG_CONST, **_CONFIG_STACK, **_GAIN_BACKOFF, **_RESTORE_BLOCK}
_SINGLE_READ = {0x207b9: 0xf00a, 0x207fd: 0xf00a, 0x20818: 0xf00a, 0x20867: 0xf00a,
                0x20879: 0xf00a, 0x208db: 0xf00d, 0x2092b: 0xf00d, 0x200e1: 0xf223, 0x20a07: 0xf223}


def _suffix(pc):
    if 0x2033e <= pc <= 0x20522 or 0x73e00 <= pc <= 0x73e2d:
        return ()
    if pc in (0x21155, 0x2115c):
        return (0x1fc70, 0x21151 if pc == 0x21155 else 0x21158)
    if 0x1fdfa <= pc <= 0x1fe14:
        return (0x1fdfa,)
    if 0x1fe69 <= pc <= 0x1fe7c:
        return (0x1fe69,)
    if 0x137ee <= pc <= 0x13807:
        return (0x1ffa9, 0x137ee)
    if 0x3fd07 <= pc <= 0x3fd1e:
        return (0x1ffa9, 0x3fd07)
    if 0x1ffa9 <= pc <= 0x2000e:
        return (0x1ffa9,)
    if pc == 0x211e9:
        return (0x2127a, 0x211c3)
    return (0x2127a,)


class NativeRXCalibration:
    def __init__(self, radio, *, samples=None):
        if samples is None:
            samples = {}
        if (type(samples) is not dict or any(type(a) is not int or a not in _INITIAL or
                type(v) is not int or not 0 <= v <= 0xffff for a, v in samples.items())):
            raise ValueError("RX initial observations require supported register addresses and uint16 words")
        self.radio, self.cpu = radio, radio.cpu
        self.words = dict(samples)
        self._outputs = {}
        self._curves = self._pending = self._tap = None
        self.measurements = []
        self.selected_tap = None
        self._post_curves = self._post_pending = None
        self.post_measurements = []
        self.post_selected_taps = {}
        self.window_operand = None
        self.window_trim = None
        self._window_next = 0x211fb
        self.window_stopped = False
        self._reconfig_read = None
        self._selector1_curve = self._selector1_pending = None
        self.selector1_samples = []
        self.metric = NativeRXMetric(self)
        self.comparator = self._comparator_edge = self._second_saved = None
        self.comparisons = []
        self.restore_writes = []
        self.end_strobes = []

    def bind_comparator(self, limits, second):
        if (self.comparator is not None or self._tap is not None or type(limits) is not tuple
                or len(limits) != 64 or any(type(v) is not int or not -1 <= v < 64 for v in (*limits, second))):
            raise ValueError("bind six-bit comparator limits (-1 for no crossing) before boot")
        self.comparator = limits, second

    def empty_table_copy(self, item):
        # 2025f partitions exactly twenty entries into three buckets; GCC
        # emits both concatenation copies even when a bucket is empty.
        c = self.cpu
        if (not self.window_stopped or not c._executing or c.reg["AL"] != 0 or
                tuple(self.radio.driver_frames()) != _ROOT + (0x2025f,)):
            return False
        y = c.reg["Y"]
        first, last, middle = (c.read(y + i) for i in (0x2a, 0x2b, 0x2c))
        src, dst = c.reg["X"], c.reg["AH"]
        if (item.start == 0x20309 and (middle or src != y + 1 or dst != 0xe950 + first)
                or item.start == 0x20312 and (last or src != y + 0x15 or dst != 0xe950 + first + middle)
                or item.start not in (0x20309, 0x20312) or first + last + middle != 20
                or not c._is_ram(src) or not c._is_ram(dst) or len(c._copy_events) >= 4096):
            return False
        c._unknown_registers.update(("AH", "X"))
        c._unknown_flags.update(c.flags)
        c._copy_events.append({"word": item.start, "sourceWord": src, "destinationWord": dst, "words": 0,
                              "scope": "compiler empty RX table segment; silicon unverified",
                              "emptyCopyInference": True, "memoryReadOrWritten": False})
        c.pc, c.steps = item.next_address, c.steps + 1
        return True

    def bind_selector1(self, curve):
        if (self._selector1_curve is not None or self._tap is not None or type(curve) is not tuple
                or len(curve) != 8 or any(type(v) is not int or not 0 <= v < 1024 for v in curve)):
            raise ValueError("bind eight uint10 selector-1 samples before receiver calibration")
        self._selector1_curve = curve

    def bind_post_balance(self, mode5, mode6):
        """Bind explicit eight-tap ADC curves for the two F01A sweeps."""
        if (self._post_curves is not None or self._tap is not None or any(
                type(c) is not tuple or len(c) != 8 or
                any(type(v) is not int or not 0 <= v < 1024 for v in c) for c in (mode5, mode6))):
            raise ValueError("bind two eight-entry uint10 post-balance curves before RX calibration")
        self._post_curves = {5: mode5, 6: mode6}

    def _post_handles(self, pc, address):
        return (self._post_curves is not None and self.selected_tap is not None and
                address in (_POST_READ.get(pc), _POST_WRITE.get(pc)) and
                tuple(self.radio.driver_frames()) == _ROOT + _POST_SUFFIX.get(pc, ()))

    def _window_handles(self, pc, address):
        site = _WINDOW.get(pc)
        return (site is not None and address == site[0] and self.post_selected_taps.keys() == {5, 6}
                and tuple(self.radio.driver_frames()) == _ROOT + site[1])

    def _reconfig_handles(self, pc, address):
        suffix = (0x200da,) if 0x200da <= pc <= 0x20126 else ()
        if pc in _RESTORE_BLOCK:
            suffix = (0x1fe15,)
        if pc in (0x21155, 0x2115c):
            return (self.window_stopped and address == 0xf02a and tuple(self.radio.driver_frames()) ==
                    _ROOT + (0x1fc5d, 0x21151 if pc == 0x21155 else 0x21158))
        if not self.window_stopped or tuple(self.radio.driver_frames()) != _ROOT + suffix:
            return False
        return ((pc in (0x20a92, 0x20a95) and address == 0x39)
                or (pc in (0x2010e, 0x20a23) and address == 0xf006) or (pc, address) == (0x20a37, 0xf223)
                or (pc in self.metric.READ and address == 0xf23f) or _SINGLE_READ.get(pc) == address
                or _RECONFIG_STORES.get(pc, (None, None))[0] == address or
                _RECONFIG_READ.get(pc, (None, None))[1] == address or
                _RECONFIG_WRITE.get(pc, (None, None))[0] == address)

    def bind(self, selector3, selector4):
        """Two 32-entry, 10-bit response curves for the F018 balance search."""
        if (self._curves is not None or self._tap is not None or any(
                type(c) is not tuple or len(c) != 32 or
                any(type(v) is not int or not 0 <= v < 1024 for v in c) for c in (selector3, selector4))):
            raise ValueError("bind two 32-entry uint10 RX ADC curves before the first trim")
        self._curves = (selector3, selector4)

    def handles(self, cpu, address):
        return (cpu is self.cpu and cpu._executing and type(address) is int and
                (self._reconfig_handles(cpu.pc, address) or self._window_handles(cpu.pc, address)
                 or self._post_handles(cpu.pc, address) or
                 (address in (_READ.get(cpu.pc), _WRITE.get(cpu.pc)) and
                  tuple(self.radio.driver_frames()) == _ROOT + _suffix(cpu.pc))))

    def _output(self, address):
        for row in reversed(self.cpu.baseband_registers.outputs):
            if row["address"] == address:
                if row["pc"] == _OUTPUT[address]:
                    return row
                break
        raise NativeExecutionError("missing-RX-original-output", address)

    def _bank(self, address):
        if address in self.cpu.baseband_registers._words:
            return self.cpu.baseband_registers._words
        if address in _INITIAL or address in _STORE_ONLY:
            return self.words
        return self.radio._bank(address)

    def _value(self, address):
        if address in _OUTPUT:
            row = self._output(address)
            latched = self._outputs.get(address)
            return latched[1] if latched and latched[0] is row else row["value"]
        value = (self.radio.cold_clock_value(address) if self.radio.cold_reset
                 and 0xf992 <= address <= 0xf995 else self._bank(address).get(address))
        if value is None and address == 0xf106:
            value = self.words.get(address)  # Save-time observation, never seed the baseband owner.
        if value is None:
            raise NativeExecutionError("missing-RX-initial-observation", address)
        return value

    def read(self, pc, address):
        if pc != self.cpu.pc or not self.handles(self.cpu, address):
            raise NativeExecutionError("unsupported-RX-read", address)
        if self._reconfig_handles(pc, address):
            if pc in self.metric.READ:
                return self.metric.read(pc)
            if pc in (0x21155, 0x2115c):
                return self._value(address)
            if address == 0xf006:
                if self.comparator is None:
                    raise NativeExecutionError("missing-RX-comparator-input", address)
                first = pc == 0x2010e
                bit = 1 if first else 2
                if (self._comparator_edge != ("armed", bit) or self._value(0xf223) != 15 or
                        (first and self.cpu.instruction_words[-2:] != [0x1c639, pc]) or
                        (not first and self.cpu.instruction_words[-2:] != [0x20a21, pc])):
                    raise NativeExecutionError("unarmed-RX-comparator", address)
                selector = (self._value(0xf01f) >> 4) & 63
                tap = ((self._value(0xf01c) >> 8) if first else self._value(0xf022)) & 63
                limit = self.comparator[0][selector] if first else self.comparator[1]
                result = bit if tap <= limit else 0
                if len(self.comparisons) >= 192:
                    raise NativeExecutionError("RX-comparator-sample-limit", address)
                self.comparisons.append((bit, selector, tap, result))
                if first:
                    self._comparator_edge = None
                return result
            if pc in _SINGLE_READ:
                if pc == 0x20a07:
                    self._second_saved = self._value(address)
                return self._value(address)
            if pc not in _RECONFIG_READ or self._reconfig_read is not None:
                raise NativeExecutionError("unexpected-RX-reconfiguration-read", address)
            old = self._value(address)
            self._reconfig_read = (*_RECONFIG_READ[pc], old)
            return old
        if self._window_handles(pc, address):
            if pc in (0x2060f, 0x20632) and self.window_operand is not None:
                return self._value(address)
            if pc != self._window_next or pc != 0x211ff or self.cpu.reg["X"] != address:
                raise NativeExecutionError("unexpected-RX-window-read", address)
            self._window_next = 0x21201
            return self._value(address)
        if self._post_handles(pc, address) and _POST_READ.get(pc) == address:
            if address != 0xf02c:
                return self._value(address)
            if self.window_stopped:
                tap = self._value(0xf00b) & 7
                if self._selector1_curve is None:
                    raise NativeExecutionError("missing-selector1-RX-observation", address)
                if self._selector1_pending != (pc, tap) or self._value(0xf02a) != 0xb9:
                    raise NativeExecutionError("unexpected-selector1-RX-observation", address)
                raw = self._selector1_curve[tap]
                if pc == 0x21317:
                    self._selector1_pending = (0x21323, tap)
                else:
                    self.selector1_samples.append((tap, raw))
                    self._selector1_pending = None
                return raw << 6 | 0x20
            mode = self._value(0xf01d) >> 8 & 15
            shift = {5: 8, 6: 12}.get(mode)
            tap = self._value(0xf01a) >> shift & 7 if shift is not None else None
            if (self._post_pending != (pc, mode, tap) or self._value(0xf02a) != 0xbb or
                    self._value(0xf01b) & 7 != 7):
                raise NativeExecutionError("unexpected-post-balance-RX-read", address)
            raw = self._post_curves[mode][tap]
            if pc == 0x21317:
                self._post_pending = (0x21323, mode, tap)
            else:
                self._post_pending = None
                self.post_measurements.append((mode, tap, raw))
            return (raw << 6) | 0x20
        if _READ.get(pc) != address:
            raise NativeExecutionError("unsupported-RX-read", address)
        if address != 0xf02c:
            return self._value(address)
        if self._curves is None or self._pending is None:
            raise NativeExecutionError("missing-RX-conversion", address)
        expected, selector = self._pending
        if expected != pc or self._tap != (self._value(0xf018) >> 8 & 31):
            raise NativeExecutionError("out-of-order-RX-status", address)
        raw = self._curves[selector - 3][self._tap]
        # One immediate busy assertion/deassertion per actual start/stop edge.
        valid_word = (raw << 6) | 0x20
        next_pc, word = {0x21295: (0x212b9, 0), 0x212bb: (0x212e4, 0x10),
                         0x212e8: (0x212ff, valid_word), 0x212ff: (0x2130b, valid_word),
                         0x2130b: (0x2130d, valid_word)}[pc]
        control = selector | (0xb8 if pc == 0x212bb else 0x38)
        if self._value(0xf02a) != control:
            raise NativeExecutionError("RX-control-changed-during-conversion", address)
        self._pending = (next_pc, selector)
        return word

    def write(self, pc, address, value):
        if (pc != self.cpu.pc or not self.handles(self.cpu, address)
                or type(value) is not int or not 0 <= value <= 0xffff):
            raise NativeExecutionError("unsupported-RX-write", address)
        if self._reconfig_handles(pc, address):
            if address == 0x39:
                if (len(self.restore_writes) != 6 or (pc, value, len(self.end_strobes)) not in
                        ((0x20a92, 0x200, 0), (0x20a95, 0x400, 1))):
                    raise NativeExecutionError("invalid-RX-end-strobe", address)
                self.end_strobes.append(value)
                return
            if (pc, address) == (0x20a37, 0xf223):
                if self._second_saved != value or self._comparator_edge != ("armed", 2):
                    raise NativeExecutionError("invalid-RX-comparator-restore", address)
                self._latch(address, value)
                self._second_saved = self._comparator_edge = None
                return
            if pc in _RECONFIG_STORES:
                source = _RECONFIG_STORES[pc][1]
                if pc in _GAIN_BACKOFF:
                    expected = self.cpu.read(self.cpu.reg["Y"] + source) - 2
                elif pc in _RESTORE_BLOCK:
                    ptr = self.cpu.reg["X"]
                    if ptr != self.cpu.reg["Y"] + 8:
                        raise NativeExecutionError("invalid-RX-restore-block", address)
                    expected = self.cpu.read(ptr + source)
                else:
                    expected = (source if pc in _CONFIG_CONST else self.cpu.read(
                        source + (self.cpu.reg["Y"] if pc in _CONFIG_STACK else 0)))
                if value != expected:
                    raise NativeExecutionError("unexpected-RX-reconfiguration-source", address)
                if pc in self.metric.RISE or pc in self.metric.FALL:
                    self.metric.edge(pc, self._value(address), value)
                self._latch(address, value)
                if pc in _RESTORE_BLOCK:
                    self.restore_writes.append((address, value))
                return
            old = self._value(address)
            if (self._reconfig_read != (pc, address, old) or pc not in _RECONFIG_WRITE
                    or (old ^ value) & ~_RECONFIG_WRITE[pc][1]):
                raise NativeExecutionError("unexpected-RX-reconfiguration-write", address)
            if pc == 0x20701:
                tap = value & 7
                if (tap != len(self.selector1_samples) or self._selector1_pending is not None
                        or self._value(0xf02a) != 0xb9):
                    raise NativeExecutionError("unexpected-selector1-RX-trim", address)
                self._selector1_pending = (0x21317, tap)
            if pc in (0x20104, 0x20109, 0x20a15, 0x20a1a):
                mask, bit = (16, 1) if pc < 0x20200 else (4, 2)
                rising = pc in (0x20104, 0x20a15)
                if (bool(value & mask) != rising or (old ^ value) != mask or self._comparator_edge !=
                        (None if rising else ("high", bit))):
                    raise NativeExecutionError("invalid-RX-comparator-strobe", address)
                self._comparator_edge = ("high" if rising else "armed", bit)
            self._latch(address, value)
            if pc in (0x20863, 0x208c2, 0x2097a):
                self.metric.commits.append((pc, value))
            self._reconfig_read = None
            return
        if self._window_handles(pc, address):
            cpu = self.cpu
            if pc in (0x20613, 0x20636) and self.window_operand is not None:
                if value != cpu.reg["AL"] or (value ^ self._value(address)) & 0xfff0:
                    raise NativeExecutionError("unexpected-RX-counter-trim", address)
                self._latch(address, value)
                if pc == 0x20636:
                    self.window_trim = value & 15
                return
            if (pc != self._window_next or pc == 0x211ff or cpu.reg["X"] != 0xf02a
                    or value != cpu.reg["AL"]):
                raise NativeExecutionError("unexpected-RX-window-write", address)
            if pc == 0x211fb:
                if value != cpu.read(cpu.reg["Y"] + 3):
                    raise NativeExecutionError("unexpected-RX-window-operand", address)
                self.window_operand = value
            elif ((pc == 0x211e9 and value != 0x3b) or
                  (pc == 0x21201 and value != (self._value(address) | 0x40))):
                raise NativeExecutionError("unexpected-RX-window-control", address)
            self._latch(address, value)
            self._window_next = {0x211fb: 0x211e9, 0x211e9: 0x211ff, 0x21201: 0x211fb}[pc]
            return
        if self._post_handles(pc, address) and _POST_WRITE.get(pc) == address:
            self._write_post(pc, address, value)
            return
        if _WRITE.get(pc) != address:
            raise NativeExecutionError("unsupported-RX-write", address)
        if address not in _STORE_ONLY:
            old = self._value(address)
        if address == 0xf018:
            tap = value >> 8 & 31
            if (self._pending or self.selected_tap is not None or (old ^ value) & 0xe0ff or
                    (pc == 0x204fe and (tap != len(self.measurements) // 2 or len(self.measurements) % 2
                                          or tap != (0 if self._tap is None else self._tap + 1))) or
                    (pc == 0x20522 and len(self.measurements) != 64)):
                raise NativeExecutionError("unexpected-RX-trim-write", address)
            if pc == 0x20522:
                self.selected_tap = tap  # Observe the original store; never compute or supply its winner.
            else:
                self._tap = tap
        if address == 0xf02a:
            selector = 3 + len(self.measurements) % 2
            if pc == 0x211e9:
                if (self._tap is None or self._tap != len(self.measurements) // 2 or
                        self._pending or value != (0x38 | selector)):
                    raise NativeExecutionError("unexpected-RX-selector", address)
                self._pending = (0x21295, selector)
            else:
                required = {0x212b9: 0xb8 | selector, 0x212e4: 0x38 | selector, 0x2130d: 0}[pc]
                if self._pending != (pc, selector) or value != required:
                    raise NativeExecutionError("unexpected-RX-conversion-edge", address)
                if pc == 0x2130d:
                    self.measurements.append((self._tap, selector, self._curves[selector - 3][self._tap]))
                    self._pending = None
                else:
                    self._pending = (0x212bb if pc == 0x212b9 else 0x212e8, selector)
        self._latch(address, value)

    def _write_post(self, pc, address, value):
        old = self._value(address)
        if address == 0xf02a:
            required = {0x211e9: (0, 0x3b), 0x21224: (0x3b, 0xbb), 0x21166: (0xbb, 0)}
            if self.window_stopped:
                required = {0x211e9: (0, 0x39), 0x21224: (0x39, 0xb9), 0x21166: (0xb9, 0)}
            elif pc == 0x21166 and self.window_operand is not None:
                if self.radio.frequency_counter.pending is not None or self._window_next != 0x211fb:
                    raise NativeExecutionError("unexpected-RX-counter-stop", address)
                required[pc] = (0x7b, 0)
            if (old, value) != required[pc] or self._post_pending is not None:
                raise NativeExecutionError("unexpected-post-balance-RX-control", address)
            if pc == 0x21166 and self.window_operand is not None:
                self.window_stopped = True
        if pc in (0x2054c, 0x20569, 0x20596, 0x205b3):
            mode = 5 if pc < 0x20596 else 6
            shift = 8 if mode == 5 else 12
            tap = value >> shift & 7
            count = len(self.post_measurements) - (mode - 5) * 8
            commit = pc in (0x20569, 0x205b3)
            if (self._post_pending is not None or mode in self.post_selected_taps or
                    (old ^ value) & ~(7 << shift) or self._value(0xf01d) >> 8 & 15 != mode or
                    self._value(0xf02a) != 0xbb or self._value(0xf01b) & 7 != 7 or
                    (count != 8 if commit else count != tap)):
                raise NativeExecutionError("unexpected-post-balance-RX-trim", address)
            if commit:
                self.post_selected_taps[mode] = tap
            else:
                self._post_pending = (0x21317, mode, tap)
        self._latch(address, value)

    def _latch(self, address, value):
        if self.radio.cold_reset and address == 0xf995:
            self.radio.write_cold_clock(self.cpu.pc, value)
        elif address in _OUTPUT:
            self._outputs[address] = (self._output(address), value)
        else:
            self._bank(address)[address] = value
