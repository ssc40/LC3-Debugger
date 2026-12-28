"""The LC-3 itself: memory, registers, instruction execution, traps and undo.

This module knows nothing about the terminal. It talks to an `io` object with
write(text), read() -> char (blocking) and poll() -> char or None.

`edition` picks between the two published behaviours that differ:

    2  LEA sets the condition codes; TRAP saves the return address in R7 (and
       overwrites it); JSRR R7 reads R7 after the link is written. This is what
       the ECE 120 handout's state machine shows.
    3  LEA leaves the condition codes alone; TRAP pushes PSR and PC on the
       system stack and returns with RTI, so R7 survives; JSRR R7 works.
"""

import random
from collections import deque, namedtuple

from .assembler import CODE, DATA
from .isa import DDR, DSR, KBDR, KBSR, MCR, TRAPS, disassemble, hex4, sext

UNLOADED, WRITTEN = 0, 3  # memory kinds, alongside CODE and DATA

Frame = namedtuple("Frame", "ret target site parent depth")


class Fault(Exception):
    """The program did something it cannot continue from. The machine has not moved."""


class Suspicious(Exception):
    """The next instruction is legal but almost certainly a bug. Stepping again runs it."""


class Machine:
    HISTORY = 200000

    def __init__(self, program, io, edition=2, seed=None):
        self.program, self.io, self.edition, self.seed = program, io, edition, seed
        self.reset()

    def reset(self):
        self.mem = [0] * 0x10000
        self.kind = bytearray(0x10000)
        self.regs = [0] * 8
        if self.seed is not None:
            rng = random.Random(self.seed)
            self.mem = [rng.randrange(0x10000) for _ in range(0x10000)]
            self.mem[:0x100] = [0] * 0x100  # keep the trap table empty
            self.regs = [rng.randrange(0x10000) for _ in range(8)]
        for addr, (word, kind) in self.program.words.items():
            self.mem[addr], self.kind[addr] = word, kind
        self.pc = self.program.start
        self.psr = 0x8002  # user mode, priority 0, Z set
        self.saved_ssp, self.saved_usp = 0x3000, 0
        self.key = None    # character waiting in KBDR
        self.mcr = 0x8000
        self.halted = False
        self.steps = 0
        self.frames = None
        self.accepted = set()
        self.history = deque(maxlen=self.HISTORY)

    # -- state helpers ----------------------------------------------------

    @property
    def depth(self):
        return self.frames.depth if self.frames else 0

    @property
    def cc(self):
        return {4: "N", 2: "Z", 1: "P"}.get(self.psr & 7, "-")

    def set_cc(self, value):
        self.psr = self.psr & ~7 | (4 if value & 0x8000 else 1 if value else 2)

    def poke(self, addr, value):
        """Write plain memory, remembering the old contents for undo."""
        self._writes.append((addr, self.mem[addr], self.kind[addr]))
        self.mem[addr], self.kind[addr] = value, WRITTEN

    def load(self, addr):
        if addr >= 0xFE00:
            if addr == KBSR:
                if self.key is None:
                    self.key = self.io.poll()
                    if self.key is not None:
                        self._consumed.append(self.key)
                return 0x8000 if self.key is not None else 0
            if addr == KBDR:
                char, self.key = self.key, None
                self._last_key = ord(char) & 0xFF if char is not None else self._last_key
                return self._last_key
            if addr == DSR:
                return 0x8000
            if addr == MCR:
                return self.mcr
        return self.mem[addr]

    def store(self, addr, value):
        if addr == DDR:
            self.io.write(chr(value & 0xFF))
        elif addr == MCR:
            self.mcr = value
            self.halted = not value & 0x8000
        elif addr not in (KBSR, KBDR, DSR):
            self.poke(addr, value)

    _last_key = 0
    _writes = ()
    _consumed = ()

    def read_char(self):
        if self.key is not None:
            char, self.key = self.key, None
        else:
            char = self.io.read()
            self._consumed.append(char)
        return ord(char) & 0xFF

    # -- running ----------------------------------------------------------

    def step(self):
        """Execute one instruction. Raises Fault or Suspicious without moving."""
        if self.halted:
            raise Fault("the program has halted")
        pc = self.pc
        kind = self.kind[pc]
        if kind == UNLOADED:
            raise Fault("PC is %s, where nothing was loaded. The program ran off the end of its code "
                        "(missing HALT or RET?) or jumped to a bad address" % hex4(pc))
        word = self.mem[pc]
        if pc not in self.accepted:
            self.check(pc, kind, word)
        before = (pc, self.psr, self.regs[:], self.frames, self.saved_ssp, self.saved_usp,
                  self.key, self.mcr, self.halted, self._last_key)
        self._writes, self._consumed = [], []
        self.pc = (pc + 1) & 0xFFFF
        try:
            self.execute(pc, word)
            if self.pc == pc and word >> 12 in (0x0, 0xC):
                raise Fault("%s at %s jumps to itself, so the program is stuck in an infinite loop"
                            % (disassemble(pc, word, self.program.names), hex4(pc)))
        except BaseException:
            self.restore(before, self._writes, self._consumed)
            raise
        self.steps += 1
        self.history.append((before, self._writes, self._consumed))

    def restore(self, before, writes, consumed):
        for addr, value, kind in reversed(writes):
            self.mem[addr], self.kind[addr] = value, kind
        for char in reversed(consumed):
            self.io.unread(char)
        (self.pc, self.psr, regs, self.frames, self.saved_ssp, self.saved_usp,
         self.key, self.mcr, self.halted, self._last_key) = before
        self.regs = regs[:]

    def back(self):
        """Undo one instruction. Returns False when there is no more history."""
        if not self.history:
            return False
        self.restore(*self.history.pop())
        self.steps -= 1
        return True

    def check(self, pc, kind, word):
        if kind == DATA:
            self.accepted.add(pc)
            raise Suspicious("PC is %s, which holds data (.FILL, .BLKW or .STRINGZ), not an instruction. "
                             "Is a HALT, RET or BR missing just before it?" % hex4(pc))
        if word & 0xF1C0 == 0xC1C0:  # RET
            target = self.regs[7]
            if self.find_frame(target) is None:
                self.accepted.add(pc)
                raise Suspicious(self.explain_bad_return(target))

    def find_frame(self, target):
        frame = self.frames
        while frame is not None:
            if frame.ret == target:
                return frame
            frame = frame.parent
        return None

    def explain_bad_return(self, target):
        if self.frames is None:
            return "RET with no subroutine call active; it will jump to R7 = %s" % hex4(target)
        text = "RET will jump to R7 = %s, but this subroutine should return to %s." % (
            hex4(target), hex4(self.frames.ret))
        site = (target - 1) & 0xFFFF
        word = self.mem[site]
        if self.kind[site] == CODE and (word >> 12 == 0x4 or (word >> 12 == 0xF and self.edition == 2)):
            text += " The %s at %s overwrote R7. Save R7 at the start of the subroutine and restore it before RET." % (
                disassemble(site, word, self.program.names), hex4(site))
        else:
            text += " R7 was changed inside the subroutine."
        return text

    def execute(self, pc, word):
        regs = self.regs
        op = word >> 12
        dr, base = (word >> 9) & 7, (word >> 6) & 7
        near = (self.pc + sext(word, 9)) & 0xFFFF
        if op == 0x1 or op == 0x5:      # ADD, AND
            second = sext(word, 5) if word & 0x20 else regs[word & 7]
            regs[dr] = (regs[base] + second) & 0xFFFF if op == 0x1 else regs[base] & second
            self.set_cc(regs[dr])
        elif op == 0x0:                 # BR
            if dr & self.psr & 7:
                self.pc = near
        elif op in (0x2, 0x6, 0xA):     # LD, LDR, LDI
            if op == 0x6:
                near = (regs[base] + sext(word, 6)) & 0xFFFF
            elif op == 0xA:
                near = self.load(near)
            regs[dr] = self.load(near)
            self.set_cc(regs[dr])
        elif op in (0x3, 0x7, 0xB):     # ST, STR, STI
            if op == 0x7:
                near = (regs[base] + sext(word, 6)) & 0xFFFF
            elif op == 0xB:
                near = self.load(near)
            self.store(near, regs[dr])
        elif op == 0x9:                 # NOT
            regs[dr] = regs[base] ^ 0xFFFF
            self.set_cc(regs[dr])
        elif op == 0xE:                 # LEA
            regs[dr] = near
            if self.edition == 2:
                self.set_cc(near)
        elif op == 0xC:                 # JMP, RET
            self.pc = regs[base]
            if base == 7:
                frame = self.find_frame(self.pc)
                if frame:
                    self.frames = frame.parent
        elif op == 0x4:                 # JSR, JSRR
            link, target = self.pc, regs[base]
            regs[7] = link
            if word & 0x800:
                target = (link + sext(word, 11)) & 0xFFFF
            elif self.edition == 2:
                target = regs[base]
            self.call(link, target, pc)
        elif op == 0xF:
            self.trap(pc, word & 0xFF)
        elif op == 0x8:
            self.rti()
        else:
            raise Fault("illegal opcode 1101 at %s (%s)" % (hex4(pc), hex4(word)))

    def call(self, link, target, site):
        self.frames = Frame(link, target, site, self.frames, self.depth + 1)
        self.pc = target

    def is_builtin_trap(self, vector):
        return self.kind[vector] == UNLOADED and vector in TRAPS

    def trap(self, pc, vector):
        link = self.pc
        if self.is_builtin_trap(vector):
            self.service(TRAPS[vector])
            if self.halted:
                self.pc = pc  # stay on the HALT rather than pointing past the code
            if self.edition == 2:
                self.regs[7] = link
            return
        if self.kind[vector] == UNLOADED:
            raise Fault("TRAP x%02X at %s has no service routine. The built-in ones are x20 to x25"
                        % (vector, hex4(pc)))
        if self.edition == 2:
            self.regs[7] = link
        else:
            old_psr = self.psr
            if old_psr & 0x8000:
                self.saved_usp, self.regs[6] = self.regs[6], self.saved_ssp
                self.psr &= 0x7FFF
            for value in (old_psr, link):
                self.regs[6] = (self.regs[6] - 1) & 0xFFFF
                self.poke(self.regs[6], value)
        self.call(link, self.mem[vector], pc)

    def rti(self):
        if self.psr & 0x8000:
            raise Fault("RTI in user mode is a privilege violation")
        sp = self.regs[6]
        self.pc = self.load(sp)
        self.psr = self.load((sp + 1) & 0xFFFF)
        self.regs[6] = (sp + 2) & 0xFFFF
        if self.psr & 0x8000:
            self.saved_ssp, self.regs[6] = self.regs[6], self.saved_usp
        frame = self.find_frame(self.pc)
        if frame:
            self.frames = frame.parent

    def service(self, name):
        """The standard trap routines, run in one step. Only R0 (and R7 in edition 2) changes."""
        if name == "GETC":
            self.regs[0] = self.read_char()
        elif name == "OUT":
            self.io.write(chr(self.regs[0] & 0xFF))
        elif name == "IN":
            self.io.write("\nInput a character> ")
            self.regs[0] = self.read_char()
            self.io.write(chr(self.regs[0]) + "\n")
        elif name == "HALT":
            self.halted = True
        else:
            self.io.write(self.string_at(self.regs[0], packed=name == "PUTSP"))

    def string_at(self, addr, packed=False):
        chars = []
        for i in range(0x10000):
            word = self.mem[(addr + i) & 0xFFFF]
            if word == 0:
                return "".join(chars)
            chars.append(chr(word & 0xFF))
            if packed:
                if word >> 8 == 0:
                    return "".join(chars)
                chars.append(chr(word >> 8))
        raise Fault("the string at %s has no x0000 terminator" % hex4(addr))
