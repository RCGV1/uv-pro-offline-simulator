//! Bounded instruction batches for the frozen assisted VM. Python executes
//! services, devices, heap ownership changes and exceptional instructions.
//! See xap2_trace.decode and VMModel._execute_decoded for the reference ISA.

const AH: usize = 0;
const AL: usize = 1;
const XH: usize = 2;
const X: usize = 3;
const Y: usize = 4;
const Z: u16 = 1;
const N: u16 = 2;
const S: u16 = 4;
const C: u16 = 8;
const MASK24: u32 = 0xff_ffff;

#[repr(C)]
struct Entry {
    pc: u32,
    reg: [u16; 5],
    guest_step: u32,
}

#[repr(C)]
struct Frame {
    entry: u32,
    top: u16,
    size: u16,
}

#[repr(C)]
pub struct State {
    pc: u32,
    reg: [u16; 5],
    flags: u16,
    rom_start: u32,
    rom_end: u32,
    steps: u32,
    cursor: u32,
    stack_lower: u16,
    stack_upper: u16,
    depth: u32,
    unchanged_depth: u32,
    frame_ops: u32,
    tail: [Entry; 64],
    frames: [Frame; 1024],
    heap_owned: [u8; 0x3000],
}

struct Memory<'a> {
    words: &'a mut [u16; 65536],
    initialized: &'a mut [u8; 65536],
}

impl State {
    // Only the assisted guest has scratch words above the device windows.
    // Python refreshes heap ownership between batches. An uninitialized
    // read still returns to Python for its heap backing or fault handling.
    fn ordinary(&self, address: u16) -> bool {
        match address {
            0..=0x8ff | 0x4000..=0xd3ff | 0xfff8..=0xffff => true,
            0x1000..=0x3fff => self.heap_owned[address as usize - 0x1000] != 0,
            _ => false,
        }
    }

    // CompilerFrameVM's three-primitive expansion on the small logical stack.
    // Leave tracing, nonlogical stacks and fault details to the Python model.
    fn frame(&mut self, mem: &mut Memory, arg: u32, enter: bool, next: u32) -> Option<u32> {
        let size = -(((arg << 8) as i32) >> 8);
        if !(2..=4096).contains(&size) || self.stack_upper > 0x900 {
            return None;
        }
        let size = size as u16;
        let y = self.reg[Y];
        let top = if enter { y } else { y.checked_add(size)? };
        let bottom = top.checked_sub(size)?;
        if bottom < self.stack_lower || top > self.stack_upper || top as u32 > self.rom_start {
            return None;
        }
        let target = if enter {
            let slot = self.frames.get_mut(self.depth as usize)?;
            *slot = Frame { entry: self.pc, top, size };
            self.depth += 1;
            let t = top as usize;
            mem.words[t - 1] = self.reg[XH];
            mem.words[t - 2] = self.reg[X];
            mem.initialized[t - 2..t].fill(1);
            self.reg[Y] = bottom;
            next
        } else {
            let depth = self.depth.checked_sub(1)?;
            let slot = &self.frames[depth as usize];
            if slot.top != top || slot.size != size {
                return None;
            }
            let high = self.read(mem, top - 1)? & 255;
            let low = self.read(mem, top - 2)?;
            self.depth = depth;
            self.unchanged_depth = self.unchanged_depth.min(depth);
            self.reg[Y] = top;
            self.reg[XH] = high;
            (high as u32) << 16 | low as u32
        };
        // Nonwrapping SUB/ADD Y,size clears C/S/N. LD XH preserves flags.
        self.flags = (self.flags & 0xf0) | u16::from(self.reg[Y] == 0);
        self.frame_ops += 1;
        Some(target)
    }

    fn rom(&self, address: u16) -> bool {
        (self.rom_start..self.rom_end).contains(&(address as u32))
    }

    fn read(&self, mem: &Memory, address: u16) -> Option<u16> {
        if (0xffe0..=0xffe4).contains(&address) {
            return Some(self.reg[(address - 0xffe0) as usize]);
        }
        let i = address as usize;
        if self.ordinary(address) && (mem.initialized[i] != 0 || self.rom(address)) {
            Some(mem.words[i])
        } else {
            None
        }
    }

    fn write(&mut self, mem: &mut Memory, address: u16, value: u16) -> Option<()> {
        if self.rom(address) {
            return None;
        }
        if (0xffe0..=0xffe4).contains(&address) {
            let r = (address - 0xffe0) as usize;
            self.reg[r] = if r == XH { value & 255 } else { value };
        } else if self.ordinary(address) {
            mem.words[address as usize] = value;
        } else {
            return None;
        }
        mem.initialized[address as usize] = 1;
        Some(())
    }

    fn nz(&mut self, value: u16) {
        self.flags = (self.flags & !(N | Z)) | ((value >> 14) & N) | u16::from(value == 0);
    }

    fn accumulator(&self) -> u32 {
        ((self.reg[AH] as u32) << 16) | self.reg[AL] as u32
    }

    fn set_accumulator(&mut self, value: u32) {
        self.reg[AH] = (value >> 16) as u16;
        self.reg[AL] = value as u16;
    }

    fn shift(&mut self, kind: u16, unsigned: bool, count: u16) -> Option<()> {
        if kind >= 2 && count > 1 {
            return None;
        }
        let value = self.accumulator();
        let count = count.min(32);
        let carry = u32::from(self.flags & C != 0);
        // A zero count still samples the outgoing bit in the reference model.
        let edge = if kind & 1 == 0 { 32 - count.max(1) } else { count.max(1) - 1 };
        self.flags = (self.flags & !C) | (((value >> edge) as u16 & 1) * C);
        if count != 0 {
            self.set_accumulator(match kind {
                0 => ((value as u64) << count) as u32,
                1 if unsigned => ((value as u64) >> count) as u32,
                1 => ((value as i32 as i64) >> count) as u32,
                2 => (value << 1) | carry,
                _ => (value >> 1) | (carry << 31),
            });
        }
        Some(())
    }

    // Return the next PC on success. Every fallible check precedes mutation
    // so a declined instruction can be executed once by the Python model.
    fn step(&mut self, program: &[u16], mem: &mut Memory) -> Option<u32> {
        let mut pc = self.pc;
        let mut arg = 0u32;
        let mut prefixes = 0;
        let mut unsigned = false;
        let word = loop {
            let word = *program.get(pc as usize)?;
            if word == 9 {
                if unsigned {
                    return None;
                }
                unsigned = true;
            } else {
                // Operand digits are individually signed, including prefixes.
                arg = (arg << 8).wrapping_add((word as i16 >> 8) as u32);
                if word & 255 != 0 || (word == 0 && prefixes == 0) {
                    break word;
                }
                if prefixes == 2 {
                    return None;
                }
                prefixes += 1;
            }
            pc += 1;
        };
        let next = pc + 1;
        let link = ((self.reg[XH] as u32) << 16) | self.reg[X] as u32;
        match word {
            0 => return Some(next),
            0xfe09 => return Some(next.wrapping_add(self.reg[X] as i16 as u32) & MASK24),
            0x00e2 => return Some(link),
            _ => {}
        }
        let low = word & 255;
        let op = low >> 4;
        let mode = low & 3;
        let kind = (low >> 2) & 3;
        let r = [AH, AL, X, Y][kind as usize];
        let address = (arg as u16).wrapping_add(match mode {
            2 => self.reg[X],
            3 => self.reg[Y],
            _ => 0,
        });

        if op == 0 {
            // The special register transfers always use Y-relative addresses.
            let addr = self.reg[Y].wrapping_add(arg as u16);
            match low {
                1 => self.write(mem, addr, self.flags)?,
                5 => self.flags = self.read(mem, addr)? & 255,
                10 => self.write(mem, addr, self.reg[XH])?,
                14 => self.reg[XH] = self.read(mem, addr)? & 255,
                11 | 15 if !unsigned => return self.frame(mem, arg, low == 11, next),
                _ => return None,
            }
            return Some(next);
        }
        if op == 2 && mode != 0 {
            self.write(mem, address, self.reg[r])?;
            self.nz(self.reg[r]);
            return Some(next);
        }
        if op == 2 || op >= 14 || (op == 9 && kind == 3) {
            let f = self.flags;
            let take = match low & 0xfc {
                0x20 => f & (S | Z) == 0, // bgt
                0x24 => f & S == 0,       // bge
                0x28 => f & (S | Z) != 0, // ble
                0x2c => f & (C | Z) != 0, // bcz
                0xe4 => f & S != 0,       // blt
                0xe8 => f & N == 0,       // bpl
                0xec => f & N != 0,       // bmi
                0xf0 => f & Z == 0,       // bne
                0xf4 => f & Z != 0,       // beq
                0xf8 => f & C == 0,       // bcc
                0xfc => f & C != 0,       // bcs
                _ => true,                // bra or bsr
            };
            if !take {
                return Some(next);
            }
            let target = match mode {
                0 => pc.wrapping_add(arg) & MASK24,
                2 => link.wrapping_add(arg) & MASK24,
                _ => (link & 0xff0000) | self.read(mem, address)? as u32,
            };
            if op == 9 {
                self.reg[X] = next as u16;
                self.reg[XH] = (next >> 16) as u16 & 255;
            }
            return Some(target);
        }
        let rhs = if mode == 0 { arg as u16 } else { self.read(mem, address)? };
        let lhs = self.reg[r];
        match op {
            1 | 11..=13 => {
                let value = match op {
                    1 => rhs,
                    11 => lhs | rhs,
                    12 => lhs & rhs,
                    _ => lhs ^ rhs,
                };
                self.reg[r] = value;
                self.nz(value);
            }
            3..=8 => {
                // NADD uses complement-plus-one carry. SUB/SUBC/CMP use borrow.
                let lhs = if op == 7 { !lhs } else { lhs };
                let carry = i32::from(self.flags & C != 0);
                let result = lhs as i32 + match op {
                    3 => rhs as i32,
                    4 => rhs as i32 + carry,
                    6 => -(rhs as i32) - carry,
                    7 => rhs as i32 + 1,
                    _ => -(rhs as i32),
                };
                let c = (result >> 16) as u16 & 1;
                let s = ((lhs ^ rhs) >> 15) ^ c;
                self.flags = (self.flags & !(C | S)) | (c * C) | (s * S);
                self.nz(result as u16);
                if op != 8 {
                    self.reg[r] = result as u16;
                }
            }
            9 if kind == 0 => {
                let left = self.reg[AL];
                self.set_accumulator(if unsigned {
                    left as u32 * rhs as u32
                } else {
                    (left as i16 as i32 * rhs as i16 as i32) as u32
                });
            }
            9 if kind == 1 => {
                let value = self.accumulator();
                let (a, b, valid) = if unsigned {
                    (value as i64, rhs as i64, 0..=65535)
                } else {
                    (value as i32 as i64, rhs as i16 as i64, -32768..=32767)
                };
                let q = a.checked_div(b)?;
                if !valid.contains(&q) {
                    return None;
                }
                self.reg[AH] = (a % b) as u16;
                self.reg[AL] = q as u16;
            }
            9 => self.nz(rhs),
            10 => self.shift(kind, unsigned, rhs)?,
            _ => return None,
        }
        Some(next)
    }
}

#[no_mangle]
pub extern "C" fn xap_state_size() -> u32 {
    std::mem::size_of::<State>() as u32
}

/// Execute at most `limit` instructions, stopping at a Python boundary.
///
/// # Safety
/// The caller must supply aligned, nonoverlapping buffers for one State,
/// len program words, 65536 data words and 65536 initialization bytes.
/// The buffers must remain live and exclusively borrowed for the call.
#[no_mangle]
pub unsafe extern "C" fn xap_run(
    state: *mut State,
    program: *const u16,
    len: u32,
    memory: *mut u16,
    initialized: *mut u8,
    limit: u32,
) -> u32 {
    let state = unsafe { &mut *state };
    let program = unsafe { std::slice::from_raw_parts(program, len as usize) };
    let mut mem = Memory {
        words: unsafe { &mut *memory.cast::<[u16; 65536]>() },
        initialized: unsafe { &mut *initialized.cast::<[u8; 65536]>() },
    };
    let mut count = 0;
    while count < limit && state.pc != 0x289 {
        let before = Entry { pc: state.pc, reg: state.reg, guest_step: state.steps };
        let Some(next) = state.step(program, &mut mem) else {
            break;
        };
        state.tail[state.cursor as usize % 64] = before;
        state.cursor = state.cursor.wrapping_add(1);
        state.steps = state.steps.wrapping_add(1);
        state.pc = next;
        count += 1;
        if state.pc == 0x3d8f4 {
            break;
        }
    }
    count
}
