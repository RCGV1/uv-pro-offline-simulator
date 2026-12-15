"""Opt-in XAP2 user/interrupt X/Y banks, without hardware IRQ entry."""

from native_xap_execution import NativeExecutionError


_BANKED = ("X", "XH", "Y")


class NativeBankedRegisters:
    def __init__(self, cpu, interrupt_y):
        if type(interrupt_y) is not int or not 0 <= interrupt_y <= 0xffff:
            raise ValueError("interrupt Y requires an explicit uint16 checkpoint")
        self.user = {name: cpu.reg[name] for name in _BANKED}
        self.cpu = cpu
        self.interrupt = {"X": 0, "XH": 0, "Y": interrupt_y}
        self.user_unknown = set(cpu._unknown_registers) & set(_BANKED)
        self.interrupt_unknown = {"X", "XH"}
        self.user_mode = True
        self.mode_switches = 0
        self.rti_count = 0
        self.crt_iy_loaded = False
        self.host_selected_initial_iy = True

    @classmethod
    def from_original_crt(cls, cpu):
        instance = object.__new__(cls)
        instance.cpu = cpu
        instance.user = {name: 0 for name in _BANKED}
        instance.interrupt = {name: cpu.reg[name] for name in _BANKED}
        instance.user_unknown = set(_BANKED)
        instance.interrupt_unknown = set(_BANKED)
        instance.user_mode = False
        instance.mode_switches = 0
        instance.rti_count = 0
        instance.crt_iy_loaded = False
        instance.host_selected_initial_iy = False
        cpu.flag_control &= ~0x10
        cpu._unknown_registers.update(_BANKED)
        return instance

    def mark_original_crt_iy(self):
        if (self.user_mode or self.cpu.pc != 0x100df
                or self.cpu.reg["Y"] != 0xefe0 or "Y" in self.cpu._unknown_registers):
            raise ValueError("original CRT did not establish interrupt Y")
        self.crt_iy_loaded = True

    def checkpoint(self):
        return (dict(self.user), dict(self.interrupt), set(self.user_unknown),
            set(self.interrupt_unknown), self.user_mode, self.mode_switches,
            self.rti_count, self.crt_iy_loaded)

    def restore(self, saved):
        (self.user, self.interrupt, self.user_unknown, self.interrupt_unknown,
            self.user_mode, self.mode_switches, self.rti_count, self.crt_iy_loaded) = saved

    def switch(self, cpu, user_mode):
        if type(user_mode) is not bool:
            raise ValueError("XAP mode must be boolean")
        if user_mode == self.user_mode:
            return
        old, old_unknown = ((self.user, self.user_unknown) if self.user_mode
            else (self.interrupt, self.interrupt_unknown))
        new, new_unknown = ((self.user, self.user_unknown) if user_mode
            else (self.interrupt, self.interrupt_unknown))
        for name in _BANKED:
            old[name] = cpu.reg[name]
            if name in cpu._unknown_registers:
                old_unknown.add(name)
            else:
                old_unknown.discard(name)
            cpu.reg[name] = new[name]
            if name in new_unknown:
                cpu._unknown_registers.add(name)
            else:
                cpu._unknown_registers.discard(name)
        self.user_mode = user_mode
        self.mode_switches += 1

    def load_user(self, cpu, name, value):
        key = {"UX": "X", "UY": "Y"}.get(name)
        if key is None or type(value) is not int:
            raise ValueError("XAP user-register load requires UX or UY")
        self.user[key] = value & 0xffff
        self.user_unknown.discard(key)
        if self.user_mode:
            cpu.reg[key] = self.user[key]
            cpu._unknown_registers.discard(key)

    def store_user(self, cpu, name):
        key = {"UX": "X", "UY": "Y"}.get(name)
        if key is None:
            raise ValueError("XAP user-register store requires UX or UY")
        if self.user_mode:
            self.user[key] = cpu.reg[key]
            if key in cpu._unknown_registers:
                self.user_unknown.add(key)
        if key in self.user_unknown:
            raise NativeExecutionError("undefined-user-bank-register", cpu.pc, "program")
        return self.user[key]

    def user_scratch_address(self, address):
        if not self.user_mode or not 0xfff0 <= address <= 0xffff:
            raise ValueError("user scratch address requires user mode and top-16 word")
        if "Y" in self.interrupt_unknown:
            raise NativeExecutionError("undefined-interrupt-y-for-scratch", address)
        return (self.interrupt["Y"] - (0x10000 - address)) & 0xffff

    def load_xh(self, cpu, value):
        if self.user_mode:
            cpu.reg["XH"] = value & 0xff
            cpu._unknown_registers.discard("XH")
            return
        self.user["XH"] = value & 0xff
        self.user_unknown.discard("XH")
        cpu.reg["XH"] = (value >> 8) & 0xff
        cpu._unknown_registers.discard("XH")

    def store_xh(self, cpu):
        if "XH" in cpu._unknown_registers:
            raise NativeExecutionError("undefined-active-xh", cpu.pc, "program")
        if self.user_mode:
            return cpu.reg["XH"]
        if "XH" in self.user_unknown:
            raise NativeExecutionError("undefined-user-xh", cpu.pc, "program")
        return (cpu.reg["XH"] << 8) | self.user["XH"]

    def rti_target(self, cpu):
        if self.user_mode or {"X", "XH"} & cpu._unknown_registers:
            raise NativeExecutionError("rti-requires-defined-interrupt-return-bank", cpu.pc, "program")
        return (cpu.reg["XH"] << 16) | cpu.reg["X"]

    def complete_rti(self):
        self.rti_count += 1

    def snapshot(self):
        return {"userMode": self.user_mode,
            "userY": self.cpu.reg["Y"] if self.user_mode else self.user["Y"],
            "interruptY": self.interrupt["Y"] if self.user_mode else self.cpu.reg["Y"],
            "modeSwitches": self.mode_switches,
            "rtiCount": self.rti_count, "hardwareIRQDelivered": False,
            "initialInterruptYFromExecutedCRT": self.crt_iy_loaded,
            "initialInterruptYHostSelectedFromPinnedCRT": self.host_selected_initial_iy}
