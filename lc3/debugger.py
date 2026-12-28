"""The interactive debugger: commands, breakpoints and views."""

import os
import re
import sys

from .assembler import CODE, AsmError, load_file, parse_number, unescape
from .console import Interrupted, NoInput
from .isa import DEVICES, disassemble, hex4, pc_target, sext, signed
from .machine import Fault, Suspicious

try:
    import readline  # noqa: F401  (gives input() history and editing)
except ImportError:
    pass

HELP = """\
Running
  step [N]        (s)   run one instruction, or N, going into subroutines
  next [N]        (n)   same, but run a whole JSR or TRAP as one step
  finish          (f)   run until the current subroutine returns
  continue        (c)   run until a breakpoint, a problem, HALT or Ctrl-C
  back [N]        (b)   undo the last instruction, or the last N
  until WHERE     (u)   run until PC reaches WHERE
  reset                 start the program again, keeping breakpoints
  reload                re-read the file after you edit it, then reset

Stopping
  break WHERE [if A OP B] (br)   e.g. break LOOP    break 12 if R1 == 0
  watch R0 | WHERE        (w)    stop when a register or memory word changes
  info                    (i)    list breakpoints and watches
  delete [N]              (d)    delete number N, or all

Looking
  regs            (r)   registers, PC and condition codes
  list [WHERE]    (l)   source around WHERE (default: PC)
  mem WHERE [N]   (m)   N memory words (default 8), e.g. mem R6 4
  string WHERE          text stored at WHERE
  dis [WHERE] [N]       disassemble N words
  stack           (bt)  active subroutine calls
  symbols               labels and their addresses
  print VALUE     (p)   show a value in hex, decimal, binary and ASCII

Changing
  set R0|PC|CC|WHERE VALUE      e.g. set R0 #-5    set COUNT 10    set CC n
  input TEXT                    queue keys for GETC and IN; \\n is Enter

  help (h)   quit (q)   Enter alone repeats step, next, back, mem and list

WHERE is a label, x3000, R0-R7, PC, LABEL+2, or [LABEL] for the word stored there.
In break, until and list, a plain number is a source line."""

ALIASES = {
    "s": "step", "n": "next", "f": "finish", "c": "continue", "run": "continue", "b": "back",
    "u": "until", "br": "break", "w": "watch", "i": "info", "d": "delete", "r": "regs", "l": "list",
    "m": "mem", "bt": "stack", "p": "print", "h": "help", "?": "help", "q": "quit", "exit": "quit",
    "x": "mem", "where": "stack",
}
REPEATABLE = {"step", "next", "back", "mem", "list"}
COMPARE = {
    "==": lambda a, b: a == b, "!=": lambda a, b: a != b, "<": lambda a, b: a < b,
    ">": lambda a, b: a > b, "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b,
}


class CommandError(Exception):
    pass


class Breakpoint:
    def __init__(self, number, spec, addr, condition):
        self.number, self.spec, self.addr, self.condition = number, spec, addr, condition


class Watch:
    def __init__(self, number, spec, read):
        self.number, self.spec, self.read = number, spec, read
        self.value = read()


class Debugger:
    def __init__(self, machine, console, color=None):
        self.machine, self.console = machine, console
        self.color = sys.stdout.isatty() and "NO_COLOR" not in os.environ if color is None else color
        if self.color and os.name == "nt":
            os.system("")  # turns on ANSI colours in the Windows console
        self.breaks, self.watches = [], []
        self.next_number = 1
        self.shown = machine.regs[:]
        self.list_from = None

    # -- output -----------------------------------------------------------

    def say(self, text=""):
        self.console.end_line()
        print(text, flush=True)

    def paint(self, text, code):
        return "\x1b[%sm%s\x1b[0m" % (code, text) if self.color else text

    @property
    def program(self):
        return self.machine.program

    def place(self, addr):
        """Address with the nearest label at or before it, e.g. x3004 (LOOP+1)."""
        starts = [a for a in self.program.names if a <= addr]
        if not starts or addr - max(starts) > 256:
            return hex4(addr)
        label = self.program.names[max(starts)]
        gap = addr - max(starts)
        return "%s (%s%s)" % (hex4(addr), label, "+%d" % gap if gap else "")

    # -- values -----------------------------------------------------------

    def value(self, text, lines=False):
        """Evaluate a number, register, label, sum of those, or [address]."""
        text = text.strip()
        machine = self.machine
        if text.startswith("[") and text.endswith("]"):
            return machine.mem[self.value(text[1:-1])]
        upper = text.upper()
        if upper in self.program.symbols:
            return self.program.symbols[upper]
        if re.fullmatch(r"R[0-7]", upper):
            return machine.regs[int(upper[1])]
        if upper == "PC":
            return machine.pc
        if lines and re.fullmatch(r"\d+", text) and self.program.lines:
            return self.line_address(int(text))
        number = parse_number(text)
        if number is not None:
            if not -0x8000 <= number <= 0xFFFF:
                raise CommandError("%s does not fit in 16 bits" % text)
            return number & 0xFFFF
        match = re.fullmatch(r"(.+?)\s*([+-])\s*([^+-]+)", text)
        if match:
            left, right = self.value(match.group(1)), self.value(match.group(3))
            return (left + right if match.group(2) == "+" else left - right) & 0xFFFF
        for addr, name in DEVICES.items():
            if upper == name:
                return addr
        raise CommandError("don't know what '%s' is; try a label, x3000, #5 or R0" % text)

    def line_address(self, line):
        """Address of the first instruction or data on source line `line` or after it."""
        later = [(number, addr) for addr, number in self.program.lines.items() if number >= line]
        if not later:
            raise CommandError("nothing was assembled at or after line %d" % line)
        return min(later)[1]

    def condition(self, text):
        match = re.fullmatch(r"(.+?)\s*(==|!=|<=|>=|<|>)\s*(.+)", text)
        if not match:
            raise CommandError("a condition looks like: R1 == 0")
        left, op, right = match.groups()
        self.value(left), self.value(right)  # report mistakes now, not when it is hit
        return lambda: COMPARE[op](signed(self.value(left)), signed(self.value(right)))

    @staticmethod
    def count(args, default=1):
        if not args:
            return default
        number = parse_number(args[0])
        if number is None or number < 1:
            raise CommandError("'%s' is not a count" % args[0])
        return number

    # -- views ------------------------------------------------------------

    def show_regs(self):
        machine = self.machine
        cells = []
        for i, word in enumerate(machine.regs):
            cell = "R%d %s %6d" % (i, hex4(word), signed(word))
            cells.append(self.paint(cell, "1;33") if word != self.shown[i] else cell)
        self.say("  " + "   ".join(cells[:4]))
        self.say("  " + "   ".join(cells[4:]))
        self.say("  PC %s   CC %s   PSR %s   %d instructions run" % (
            hex4(machine.pc), machine.cc, hex4(machine.psr), machine.steps))
        self.shown = machine.regs[:]

    def row(self, addr):
        """One source or disassembly line for `addr`."""
        machine = self.machine
        here = addr == machine.pc
        mark = "*" if any(b.addr == addr for b in self.breaks) else " "
        line = self.program.lines.get(addr)
        if line and (self.program.lines.get(addr - 1) != line) and machine.mem[addr] == self.program.words[addr][0]:
            text = "%4d  %s" % (line, self.program.source[line - 1].rstrip().expandtabs(8))
        elif machine.kind[addr] == 0:
            text = "      (nothing loaded)"
        else:
            label = self.program.names.get(addr, "")
            text = "      %s%s" % (label + "  " if label else "", self.meaning(addr))
        out = "%s%s %s %s  %s" % (mark, "->" if here else "  ", hex4(addr), "%04X" % machine.mem[addr], text)
        return self.paint(out, "1;36") if here else out

    def meaning(self, addr):
        word = self.machine.mem[addr]
        if self.machine.kind[addr] != CODE:
            return "%s  %d%s" % (hex4(word), signed(word), "  '%s'" % chr(word) if 32 <= word < 127 else "")
        return disassemble(addr, word, self.program.names)

    def window(self, center, before=2, after=4):
        """Addresses around `center`, showing multi-word data once."""
        lines = self.program.lines

        def starts(addr):
            return addr not in lines or lines.get(addr - 1) != lines[addr] or addr == center

        rows, addr = [center], center - 1
        while len(rows) <= before and addr >= 0 and self.machine.kind[addr]:
            if starts(addr):
                rows.insert(0, addr)
            addr -= 1
        addr, wanted = center + 1, len(rows) + after
        while len(rows) < wanted and addr <= 0xFFFF and self.machine.kind[addr]:
            if starts(addr):
                rows.append(addr)
            addr += 1
        return rows

    def show(self):
        """The standard view after every stop."""
        self.show_regs()
        for addr in self.window(self.machine.pc):
            self.say(self.row(addr))
        note = self.preview()
        if note:
            self.say("   " + self.paint(note, "2"))
        self.list_from = None

    def preview(self):
        """What the next instruction will read, write or jump to."""
        machine = self.machine
        pc = machine.pc
        if machine.halted or machine.kind[pc] == 0:
            return ""
        word = machine.mem[pc]
        op = word >> 12
        near = pc_target(pc, word)
        if op == 0x0:
            if not word & 0xE00:
                return ""
            taken = word >> 9 & 7 & machine.psr
            return "next: CC is %s, so the branch is %s" % (
                machine.cc, "taken to " + self.place(near) if taken else "not taken")
        if op in (0x6, 0x7):
            near = (machine.regs[word >> 6 & 7] + sext(word, 6)) & 0xFFFF
        elif op in (0xA, 0xB):
            near = machine.mem[near]
        if op in (0x2, 0x6, 0xA):
            if near in DEVICES:
                return "next: reads the %s device register" % DEVICES[near]
            note = "" if machine.kind[near] else ", which was never written"
            return "next: reads %s = %s (%d)%s" % (
                self.place(near), hex4(machine.mem[near]), signed(machine.mem[near]), note)
        if op in (0x3, 0x7, 0xB):
            note = ", OVERWRITING CODE" if machine.kind[near] == CODE else ""
            return "next: writes %s to %s%s" % (hex4(machine.regs[word >> 9 & 7]), self.place(near), note)
        if op == 0xC:
            return "next: jumps to " + self.place(machine.regs[word >> 6 & 7])
        return ""

    # -- running ----------------------------------------------------------

    def run(self, done=None):
        """Run until done() is true or something stops the program. Returns why, or None if done."""
        machine, console = self.machine, self.console
        by_addr = {}
        for item in self.breaks:
            by_addr.setdefault(item.addr, []).append(item)
        for item in self.watches:
            item.value = item.read()
        try:
            with console.running():
                while True:
                    at = machine.pc
                    machine.step()
                    if machine.halted:
                        return "Program halted."
                    for item in self.watches:
                        value = item.read()
                        if value != item.value:
                            old, item.value = item.value, value
                            return "Watch %d: %s changed from %s (%d) to %s (%d) at %s" % (
                                item.number, item.spec, hex4(old), signed(old), hex4(value), signed(value),
                                self.place(at))
                    if done and done():
                        return None
                    for item in by_addr.get(machine.pc, ()):
                        if item.condition is None or item.condition():
                            return "Breakpoint %d at %s" % (item.number, self.place(machine.pc))
                    if console.interrupted:
                        return "Interrupted."
        except Interrupted:
            return "Interrupted while waiting for a key."
        except NoInput:
            return "The program is waiting for a key but there is no more input. Queue some with: input TEXT"
        except Suspicious as problem:
            return "Warning: %s\n(Stepping or continuing will run it anyway.)" % problem
        except Fault as problem:
            return "Stopped: %s." % str(problem).rstrip(".")

    def report(self, reason):
        if reason:
            alert = reason.startswith(("Warning", "Stopped"))
            self.say(self.paint(reason, "1;31" if alert else "1;32"))
        self.show()

    def do_step(self, args):
        left = [self.count(args)]

        def done():
            left[0] -= 1
            return left[0] <= 0
        self.report(self.run(done))

    def do_next(self, args):
        reason = None
        for _ in range(self.count(args)):
            depth = self.machine.depth
            reason = self.run(lambda: self.machine.depth <= depth)
            if reason:
                break
        self.report(reason)

    def do_finish(self, args):
        depth = self.machine.depth
        if not depth:
            raise CommandError("not inside a subroutine")
        self.report(self.run(lambda: self.machine.depth < depth))

    def do_continue(self, args):
        self.report(self.run())

    def do_until(self, args):
        if not args:
            raise CommandError("until needs a place, e.g. until DONE")
        target = self.value(" ".join(args), lines=True)
        self.report(self.run(lambda: self.machine.pc == target))

    def do_back(self, args):
        for done in range(self.count(args)):
            if not self.machine.back():
                self.say("Reached the start of the recorded history after %d." % done)
                break
        self.show()

    def do_reset(self, args):
        self.console.reset()
        self.machine.reset()
        self.shown = self.machine.regs[:]
        self.say("Reset.")
        self.show()

    def do_reload(self, args):
        try:
            program = load_file(self.program.path)
        except (AsmError, OSError) as problem:
            raise CommandError("%s\nStill using the previous version." % problem)
        self.machine.program = program
        for kind in (self.breaks, self.watches):
            for item in kind[:]:
                try:
                    if kind is self.breaks:
                        item.addr = self.value(item.spec, lines=True)
                    else:
                        item.read = self.watch_reader(item.spec)
                except CommandError as problem:
                    kind.remove(item)
                    self.say("Dropped %d (%s): %s" % (item.number, item.spec, problem))
        self.do_reset(args)

    # -- breakpoints ------------------------------------------------------

    def do_break(self, args):
        if not args:
            return self.do_info(args)
        where, found, condition = " ".join(args).partition(" if ")
        addr = self.value(where, lines=True)
        test = self.condition(condition) if found else None
        item = Breakpoint(self.next_number, where, addr, test)
        item.text = condition
        self.next_number += 1
        self.breaks.append(item)
        self.say("Breakpoint %d at %s%s" % (item.number, self.place(addr), " if " + condition if found else ""))

    def watch_reader(self, spec):
        if re.fullmatch(r"[Rr][0-7]", spec):
            index = int(spec[1])
            return lambda: self.machine.regs[index]
        addr = self.value(spec)
        return lambda: self.machine.mem[addr]

    def do_watch(self, args):
        if not args:
            raise CommandError("watch needs a register or address, e.g. watch R3")
        spec = " ".join(args)
        item = Watch(self.next_number, spec, self.watch_reader(spec))
        self.next_number += 1
        self.watches.append(item)
        self.say("Watch %d on %s, now %s (%d)" % (item.number, spec, hex4(item.value), signed(item.value)))

    def do_info(self, args):
        for item in self.breaks:
            self.say("%3d  break %s%s" % (item.number, self.place(item.addr), " if " + item.text if item.text else ""))
        for item in self.watches:
            self.say("%3d  watch %s" % (item.number, item.spec))
        if not self.breaks and not self.watches:
            self.say("No breakpoints or watches.")

    def do_delete(self, args):
        if not args:
            self.breaks, self.watches = [], []
            return self.say("Deleted all breakpoints and watches.")
        number = self.count(args)
        if number not in [item.number for item in self.breaks + self.watches]:
            raise CommandError("there is no breakpoint or watch %d" % number)
        self.breaks = [item for item in self.breaks if item.number != number]
        self.watches = [item for item in self.watches if item.number != number]
        self.say("Deleted %d." % number)

    # -- looking ----------------------------------------------------------

    def do_regs(self, args):
        self.show_regs()

    def do_list(self, args):
        if args:
            center, before = self.value(" ".join(args), lines=True), 4
        elif self.list_from is not None:
            center, before = self.list_from, 0
        else:
            center, before = self.machine.pc, 4
        rows = self.window(center, before, 8)
        for addr in rows:
            self.say(self.row(addr))
        after = rows[-1] + 1
        while after <= 0xFFFF and self.program.lines.get(after) == self.program.lines.get(rows[-1], -1):
            after += 1
        self.list_from = after if after <= 0xFFFF and self.machine.kind[after] else None

    def where_and_count(self, args, default):
        if len(args) > 1:
            return self.value(" ".join(args[:-1])), self.count(args[-1:])
        return (self.value(args[0]) if args else self.machine.pc), default

    def do_mem(self, args):
        if not args:
            raise CommandError("mem needs a place, e.g. mem x4000 or mem R6 4")
        start, count = self.where_and_count(args, 8)
        for addr in range(start, min(start + count, 0x10000)):
            word = self.machine.mem[addr]
            char = "'%s'" % chr(word) if 32 <= word < 127 else ""
            note = self.program.names.get(addr) or DEVICES.get(addr, "")
            if not self.machine.kind[addr] and addr not in DEVICES:
                note = (note + "  (never written)").strip()
            self.say(("  %s  %s  %6d  %-4s %s" % (hex4(addr), hex4(word), signed(word), char, note)).rstrip())
        self.last = "mem %s %d" % (hex4((start + count) & 0xFFFF), count)

    def do_string(self, args):
        if not args:
            raise CommandError("string needs a place, e.g. string MSG or string R0")
        try:
            self.say(repr(self.machine.string_at(self.value(" ".join(args)))))
        except Fault as problem:
            raise CommandError(str(problem))

    def do_dis(self, args):
        start, count = self.where_and_count(args, 10)
        for addr in range(start, min(start + count, 0x10000)):
            word = self.machine.mem[addr]
            label = self.program.names.get(addr, "")
            self.say("%s %s  %04X  %-12s %s" % (
                "->" if addr == self.machine.pc else "  ", hex4(addr), word, label,
                disassemble(addr, word, self.program.names)))

    def do_stack(self, args):
        frame = self.machine.frames
        self.say("  at %s" % self.place(self.machine.pc))
        shown = 0
        while frame and shown < 30:
            self.say("  in %s, called from %s, returns to %s" % (
                self.place(frame.target), self.place(frame.site), hex4(frame.ret)))
            frame, shown = frame.parent, shown + 1
        if frame:
            self.say("  ... %d more" % frame.depth)

    def do_symbols(self, args):
        for addr, name in sorted(self.program.names.items()):
            self.say("  %s  %s" % (hex4(addr), name))
        if not self.program.names:
            self.say("This program has no labels.")

    def do_print(self, args):
        if not args:
            raise CommandError("print needs a value, e.g. print R0 or print [COUNT]")
        word = self.value(" ".join(args))
        bits = "{:016b}".format(word)
        char = "  '%s'" % chr(word) if 32 <= word < 127 else ""
        self.say("  %s  %d  %s%s" % (
            hex4(word), signed(word), " ".join(bits[i:i + 4] for i in range(0, 16, 4)), char))

    # -- changing ---------------------------------------------------------

    def do_set(self, args):
        if len(args) < 2:
            raise CommandError("use: set R0 #5, set COUNT 10, set PC LOOP or set CC n")
        machine = self.machine
        target, text = args[0].upper(), " ".join(args[1:]).lstrip("= ")
        if target == "CC":
            bits = {"N": 4, "Z": 2, "P": 1}.get(text.upper())
            if not bits:
                raise CommandError("CC is n, z or p")
            machine.psr = machine.psr & ~7 | bits
        elif re.fullmatch(r"R[0-7]", target):
            machine.regs[int(target[1])] = self.value(text)
        elif target == "PC":
            machine.pc = self.value(text)
            machine.halted = False
        elif target == "PSR":
            machine.psr = self.value(text)
        else:
            addr, word = self.value(args[0]), self.value(text)
            machine.mem[addr] = word
            machine.kind[addr] = machine.kind[addr] or 3
            return self.say("  %s = %s (%d)" % (self.place(addr), hex4(word), signed(word)))
        self.show_regs()

    def do_input(self, args):
        text = unescape(self.rest)
        self.console.queue.extend(text)
        self.say("Queued %d character%s." % (len(text), "" if len(text) == 1 else "s"))

    def do_help(self, args):
        self.say(HELP)

    # -- command loop -----------------------------------------------------

    last = ""
    rest = ""

    def command(self, line):
        """Run one command line. Returns False to quit."""
        line = line.strip()
        if not line:
            if self.last.split(" ")[0] not in REPEATABLE:
                return True
            line = self.last
        name, _, self.rest = line.partition(" ")
        name = ALIASES.get(name.lower(), name.lower())
        if name == "quit":
            return False
        action = getattr(self, "do_" + name, None)
        self.last = (name + " " + self.rest).strip()
        if name == "list":
            self.last = "list"
        if action is None:
            self.say("Unknown command '%s'. Type help for the list." % name)
            return True
        try:
            action(self.rest.split())
        except CommandError as problem:
            self.say(str(problem))
        return True

    def loop(self):
        self.show()
        self.say("Type help for commands.")
        while True:
            self.console.end_line()
            try:
                line = input("(lc3) ")
            except EOFError:
                return self.say()
            except KeyboardInterrupt:
                self.say()
                continue
            if not self.console.is_tty:
                print(line)
            if not self.command(line):
                return None
