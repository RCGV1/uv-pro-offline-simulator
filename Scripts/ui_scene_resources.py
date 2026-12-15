"""Offline v147 UI resource contracts for isolated and native-opened Sources."""
from hashlib import sha256

from vm_assisted_hle import AssistedMemoryVM
from vm_isa_model import UnsupportedInstruction


_RAW_SHA256 = "e31044196749feba4131853607bf85d121238715232181e8ac19e261d19ca5c9"
_NAMES = {131: "FileFind", 134: "StreamFileSource", 70: "SourceMap"}
_WRAPPERS = {131: (0x18e, 0x191), 134: (0x193, 0x196), 70: (0xe6, 0xe8)}
_FILES = {0x93da: (b"fonts/icons", 12), 0xb777: (b"fonts/utf2gb", 0)}
_ICON_TOKEN = 0xf901  # Isolated opaque Source, not the native token or a data pointer.
_RESERVED, _BASE, _LIMIT = 0xf000, 0xf100, 0xf800


def _icon_cells(raw):
    if type(raw) is not bytes or len(raw) != 1225 or sha256(raw).hexdigest() != _RAW_SHA256:
        raise ValueError("requires the exact raw v147 fonts/icons bytes")
    # iFel swaps octets across tile boundaries; the last octet and pad are zero.
    return bytes(raw[i ^ 1] for i in range(len(raw) - 1)) + raw[-1:]


def _check_window(vm):
    if (vm.rom_start < _LIMIT and _RESERVED < vm.rom_end
            or vm.globals_end > _RESERVED
            or any(_RESERVED <= p < _LIMIT for p in vm.initialized_data)):
        raise ValueError("UI resource window overlaps guest data")


class NativeUIResources:
    """One stock icon view backed by the mounted OTA, not a native SourceMap implementation."""

    def __init__(self, vm):
        native = vm.native_controller
        if (native is None or native.vm_image_diagnostic is None
                or native.guest_clock_diagnostic is None
                or native.guest_clock_diagnostic["machine"] is not vm
                or native.filesystem_input is None or len(native.filesystem_mounts) != 1):
            raise ValueError("native UI resources require the mounted stock VM image diagnostic")
        filesystem = native.filesystem_input.filesystem
        entry = filesystem.entries[11]
        if (entry.path != "fonts/icons" or entry.is_directory
                or any(item.path == "fonts/utf2gb" for item in filesystem.entries)):
            raise ValueError("unexpected stock UI filesystem entries")
        _check_window(vm)
        if vm.api_names.get(70, "SourceMap") != "SourceMap" or any(
                vm.api_names.get(n) != _NAMES[n] for n in (131, 134)):
            raise ValueError("native UI resources require the original SDK bindings")
        self._icons = _icon_cells(filesystem.files[entry.path])
        self._view = native.vm_image_diagnostic
        self._vm = vm
        self.mapped_token = None

    @staticmethod
    def reserves(word):
        return _RESERVED <= word < _LIMIT

    @staticmethod
    def overlaps(pointer, count):
        return (type(pointer) is int and type(count) is int and count > 0
                and pointer < _LIMIT and _RESERVED < pointer + count)

    def contains(self, pointer, count):
        return (self._vm.native_controller.vm_image_diagnostic is self._view
                and self.matches_source(self.mapped_token)
                and _BASE <= pointer < pointer + count <= _BASE + len(self._icons))

    def read(self, pointer):
        if not self.contains(pointer, 1):
            raise UnsupportedInstruction("read outside mapped native UI resource")
        return self._icons[pointer - _BASE]

    def matches_source(self, token):
        return token is not None and token == self._view.source_token

    def _at_call(self, selector, caller, continuation):
        vm = self._vm
        entry, branch = _WRAPPERS[selector]
        y = vm.reg["Y"]
        row = vm.wrapper_branches.get(branch)
        return (vm.native_controller.vm_image_diagnostic is self._view
                and vm.pc == 0x289 and vm.reg["X"] == selector
                and vm.previous_instruction == branch and row is not None
                and (row["entryWord"], row["selector"]) == (entry, selector)
                and vm.api_names.get(selector) == _NAMES[selector]
                and vm.frame_entry_words[-2:] == [caller, entry]
                and vm.frame_stack[-1:] == [(y + 3, 3)]
                and (vm.read(y + 2) << 16 | vm.read(y + 1)) == continuation)

    def admit_utf_lookup(self, pointer, count):
        vm = self._vm
        return ((pointer, count) == (0xb777, len(b"fonts/utf2gb"))
                and self._at_call(131, 0x21288, 0x2129b)
                and vm.reg["AL"] == 1 and vm.reg["AH"] == pointer and vm.read(0x8ac) == 0
                and vm.read(vm.reg["Y"] + 3) == count
                and tuple(vm.read(pointer + n) for n in range(count)) == tuple(b"fonts/utf2gb"))

    def map_source(self, token):
        vm = self._vm
        if (not self._at_call(70, 0x10e5a, 0x10e72)
                or self._view.file_index != 12 or not self.matches_source(token)
                or token in (0, 12, _ICON_TOKEN)
                or vm.uart is not None and token == vm.uart.rx_source
                or vm.read(0x6bd) != token):
            raise UnsupportedInstruction("UI SourceMap requires the original caller and cached native icon Source")
        return _BASE


class UISceneResourcesVM(AssistedMemoryVM):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._icons = None
        self._icon_found = self._icon_open = False
        self._icon_maps = 0

    @property
    def icon_maps(self):
        return self._icon_maps

    def bind_ui_resources(self, icon_bytes):
        """Bind the raw (not normalized) pinned iFel file, without changing guest RAM."""
        if self._icons is not None:
            raise ValueError("UI resources already bound")
        cells = _icon_cells(icon_bytes)
        _check_window(self)
        if any(self.api_names.get(n, name) != name for n, name in _NAMES.items()):
            raise ValueError("conflicting UI resource API name")
        self._icons = cells
        self.api_names.update(_NAMES)

    def read(self, address):
        word = address & 0xffff
        if self._icons is not None and _RESERVED <= word < _LIMIT:
            if self._icon_maps and _BASE <= word < _BASE + len(self._icons):
                return self._icons[word - _BASE]
            raise UnsupportedInstruction("read outside mapped UI resource")
        return super().read(address)

    def write(self, address, value):
        if self._icons is not None and _RESERVED <= (address & 0xffff) < _LIMIT:
            raise UnsupportedInstruction("UI resource window is read-only")
        super().write(address, value)

    def buffer_valid(self, pointer, count, *, writing=False):
        if (self._icons is not None and type(pointer) is int and type(count) is int
                and pointer < _LIMIT and _RESERVED < pointer + count):
            return (not writing and self._icon_maps > 0
                    and _BASE <= pointer <= pointer + count <= _BASE + len(self._icons))
        return super().buffer_valid(pointer, count, writing=writing)

    def _service(self):
        selector, arg = self.reg["X"], self.reg["AL"]
        if self._icons is None or selector not in _NAMES or (selector == 70 and arg != _ICON_TOKEN):
            return super()._service()

        entry, branch = _WRAPPERS[selector]
        y = self.reg["Y"]
        call = {"selector": selector, "sdkAPIName": self.api_names.get(selector),
                "AL": arg, "AH": self.reg["AH"], "Y": y}
        self.pending_trap = dict(call)
        row = self.wrapper_branches.get(self.previous_instruction)
        if (self.pc != 0x289 or self.previous_instruction != branch or row is None
                or (row["entryWord"], row["selector"]) != (entry, selector)
                or self.frame_entry_words[-1:] != [entry] or self.frame_stack[-1:] != [(y + 3, 3)]
                or call["sdkAPIName"] != _NAMES[selector]):
            raise UnsupportedInstruction("UI resource requires a canonical executed wrapper")
        if len(self.hle_calls) >= self.MAX_HLE_CALLS:
            raise UnsupportedInstruction("HLE service budget")

        if selector == 131:
            pointer, length = call["AH"], self.read(y + 3)
            file = _FILES.get(pointer)
            if (arg != 1 or file is None or length != len(file[0])
                    or tuple(self.read(pointer + i) for i in range(length)) != tuple(file[0])):
                raise UnsupportedInstruction("UI FileFind requires an exact stock root, name and length")
            result = file[1]
            call.update(path=file[0].decode("ascii"), returnedFileIndex=result)
        elif selector == 134:
            if not self._icon_found or arg != 12 or self._icon_open:
                raise UnsupportedInstruction("UI StreamFileSource requires the looked-up stock icon file")
            result = _ICON_TOKEN
            call["returnedSourceToken"] = result
        else:
            if not self._icon_open:
                raise UnsupportedInstruction("UI SourceMap requires an open stock icon Source")
            result = _BASE
            call["returnedSourceWindow"] = result

        self.reg["AL"] = result
        self.assisted_return()
        if selector == 131 and result:
            self._icon_found = True
        elif selector == 134:
            self._icon_open = True
        elif selector == 70:
            self._icon_maps += 1
        call["isolatedUIResourceContract"] = True
        self.hle_calls.append(call)
        self.pending_trap = None
