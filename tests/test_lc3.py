import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from collections import deque

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from lc3.assembler import AsmError, assemble, load_file  # noqa: E402
from lc3.console import Console  # noqa: E402
from lc3.debugger import Debugger  # noqa: E402
from lc3.isa import disassemble  # noqa: E402
from lc3.machine import Fault, Machine, Suspicious  # noqa: E402


class FakeIO:
    def __init__(self, keys=""):
        self.keys, self.out = deque(keys), ""

    def write(self, text):
        self.out += text

    def read(self):
        return self.keys.popleft()

    def poll(self):
        return self.keys.popleft() if self.keys else None

    def unread(self, char):
        self.keys.appendleft(char)


def machine(body, keys="", edition=2, seed=None):
    return Machine(assemble(".ORIG x3000\n" + body + "\n.END"), FakeIO(keys), edition, seed)


def run(body, keys="", edition=2, limit=10000, **regs):
    m = machine(body, keys, edition)
    for name, value in regs.items():
        m.regs[int(name[1])] = value & 0xFFFF
    while not m.halted:
        m.step()
        if m.steps > limit:
            raise AssertionError("did not halt")
    return m


def word(line):
    return assemble(".ORIG x3000\n%s\n.END" % line).words[0x3000][0]


class Encoding(unittest.TestCase):
    """Expected words worked out by hand from the formats in the ISA handout."""

    CASES = {
        "ADD R1, R2, R3": 0b0001001010000011,
        "ADD R1, R2, #-1": 0b0001001010111111,
        "AND R7, R0, R5": 0b0101111000000101,
        "AND R0, R0, x0F": 0b0101000000101111,
        "NOT R4, R5": 0b1001100101111111,
        "BR #1": 0b0000111000000001,
        "BRnzp #1": 0b0000111000000001,
        "BRn #-1": 0b0000100111111111,
        "BRz #2": 0b0000010000000010,
        "BRp #2": 0b0000001000000010,
        "BRnz #0": 0b0000110000000000,
        "BRzp #0": 0b0000011000000000,
        "BRnp #0": 0b0000101000000000,
        "JMP R3": 0b1100000011000000,
        "RET": 0b1100000111000000,
        "JSR #-1": 0b0100111111111111,
        "JSRR R2": 0b0100000010000000,
        "LD R1, #5": 0b0010001000000101,
        "LDI R1, #5": 0b1010001000000101,
        "LDR R1, R6, #-2": 0b0110001110111110,
        "LEA R1, #5": 0b1110001000000101,
        "ST R1, #5": 0b0011001000000101,
        "STI R1, #5": 0b1011001000000101,
        "STR R1, R6, #31": 0b0111001110011111,
        "RTI": 0x8000, "NOP": 0, "TRAP x25": 0xF025,
        "GETC": 0xF020, "OUT": 0xF021, "PUTS": 0xF022, "IN": 0xF023, "PUTSP": 0xF024, "HALT": 0xF025,
        ".FILL x-1": 0xFFFF, ".FILL #-32768": 0x8000, ".FILL 65535": 0xFFFF, ".FILL b101": 5,
    }

    def test_every_format(self):
        for line, expected in self.CASES.items():
            with self.subTest(line):
                self.assertEqual("%04X" % word(line), "%04X" % expected)

    def test_every_word_disassembles_back_to_itself(self):
        for value in range(0x10000):
            text = disassemble(0x3000, value)
            op = value >> 12
            if op == 0xD or text == "NOP":
                continue
            if op in (0x0, 0x2, 0x3, 0xA, 0xB, 0xE) or (op == 4 and value & 0x800):
                continue  # these print an absolute address; covered below
            # ignore the bits the ISA leaves unused
            mask = {0x1: 0xFFFF if value & 0x20 else 0xFFE7, 0x5: 0xFFFF if value & 0x20 else 0xFFE7,
                    0x4: 0xF9C0, 0x8: 0xF000, 0x9: 0xFFC0, 0xC: 0xF1C0, 0xF: 0xF0FF}.get(op, 0xFFFF)
            self.assertEqual(word(text) & mask, value & mask, text)

    def test_pc_relative_disassembly_uses_labels(self):
        p = assemble(".ORIG x3000\nTOP LD R0, X\nBRn TOP\nJSR TOP\nX .FILL 1\n.END")
        self.assertEqual([disassemble(a, p.words[a][0], p.names) for a in (0x3000, 0x3001, 0x3002)],
                         ["LD R0, X", "BRn TOP", "JSR TOP"])


class Execution(unittest.TestCase):
    def test_add_and_condition_codes(self):
        for a, b, total, cc in ((1, 2, 3, "P"), (1, -1, 0, "Z"), (0, -5, 0xFFFB, "N"),
                                (0x7FFF, 1, 0x8000, "N"), (0xFFFF, 1, 0, "Z")):
            m = run("ADD R0, R1, R2\nHALT", R1=a, R2=b)
            self.assertEqual((m.regs[0], m.cc), (total, cc))
        self.assertEqual(run("ADD R0, R1, #-16\nHALT", R1=6).regs[0], 0xFFF6)

    def test_and_not(self):
        self.assertEqual(run("AND R0, R1, R2\nHALT", R1=0xF0F0, R2=0xFF00).regs[0], 0xF000)
        self.assertEqual(run("AND R0, R1, #-2\nHALT", R1=0xFFFF).regs[0], 0xFFFE)
        m = run("NOT R0, R1\nHALT", R1=0xFFFF)
        self.assertEqual((m.regs[0], m.cc), (0, "Z"))

    def test_branch_truth_table(self):
        for flags in ("n", "z", "p", "nz", "np", "zp", "nzp"):
            for value, cc in ((-1, "n"), (0, "z"), (1, "p")):
                m = run("ADD R1, R1, #0\nBR%s YES\nHALT\nYES ADD R0, R0, #1\nHALT" % flags, R1=value)
                self.assertEqual(m.regs[0], int(cc in flags), (flags, value))

    def test_loads(self):
        data = "\nHALT\nA .FILL x-7\nP .FILL A"
        for code in ("LD R0, A", "LDI R0, P", "LEA R1, A\nLDR R0, R1, #0", "LEA R1, P\nLDR R0, R1, #-1"):
            m = run(code + data)
            self.assertEqual((m.regs[0], m.cc), (0xFFF9, "N"), code)

    def test_stores_leave_cc_alone(self):
        data = "\nHALT\nA .BLKW 1\nP .FILL A"
        for code in ("ST R0, A", "STI R0, P", "STR R0, R1, #-1"):
            m = machine(code + data)
            m.regs[0], m.regs[1] = 0x8001, m.program.symbols["A"] + 1
            m.step()
            self.assertEqual((m.mem[m.program.symbols["A"]], m.cc), (0x8001, "Z"), code)

    def test_jmp_jsr_jsrr(self):
        self.assertEqual(run("LEA R1, T\nJMP R1\nHALT\nT ADD R0, R0, #4\nHALT").regs[0], 4)
        self.assertEqual(run("JSR S\nADD R0, R0, #1\nHALT\nS ADD R0, R0, #4\nRET").regs[0], 5)
        self.assertEqual(run("LEA R1, S\nJSRR R1\nADD R0, R0, #1\nHALT\nS ADD R0, R0, #4\nRET").regs[0], 5)

    def test_address_arithmetic_wraps(self):
        m = run("LDR R0, R1, #1\nHALT", R1=0xFFFF)
        self.assertEqual(m.regs[0], 0)

    def test_editions_differ_on_lea_trap_and_jsrr_r7(self):
        lea = "AND R0, R0, #0\nLEA R0, X\nHALT\nX .FILL 0"
        self.assertEqual(run(lea).cc, "P")
        self.assertEqual(run(lea, edition=3).cc, "Z")
        self.assertEqual(run("OUT\nHALT", R7=0x1234).regs[7], 0x3002)
        self.assertEqual(run("OUT\nHALT", R7=0x1234, edition=3).regs[7], 0x1234)
        for edition, target in ((2, 0x3001), (3, 0x4000)):
            m = machine("JSRR R7", edition=edition)
            m.regs[7] = 0x4000
            m.step()
            self.assertEqual((m.pc, m.regs[7]), (target, 0x3001))

    def test_user_trap_edition_2(self):
        m = run("LEA R1, H\nSTI R1, V\nTRAP x30\nADD R0, R0, #1\nHALT\nV .FILL x30\nH ADD R0, R0, #4\nRET")
        self.assertEqual(m.regs[0], 5)

    def test_user_trap_edition_3_uses_system_stack(self):
        m = machine("LEA R1, H\nSTI R1, V\nADD R2, R2, #-1\nTRAP x30\nBRn OK\nHALT\nOK ADD R0, R0, #1\nHALT\n"
                    "V .FILL x30\nH AND R0, R0, #0\nRTI", edition=3)
        m.regs[6] = 0x4444
        for _ in range(4):
            m.step()
        self.assertEqual((m.regs[6], m.psr >> 15, m.mem[0x2FFE], m.mem[0x2FFF]), (0x2FFE, 0, 0x3004, 0x8004))
        while not m.halted:
            m.step()
        self.assertEqual((m.regs[0], m.regs[6], m.psr >> 15, m.depth), (1, 0x4444, 1, 0))  # N was restored


class InputOutput(unittest.TestCase):
    def test_traps(self):
        self.assertEqual(run("GETC\nOUT\nGETC\nOUT\nHALT", "hi").io.out, "hi")
        self.assertEqual(run('LEA R0, S\nPUTS\nHALT\nS .STRINGZ "a; \\"b\\"\\n"').io.out, 'a; "b"\n')
        self.assertEqual(run("LEA R0, S\nPUTSP\nHALT\nS .FILL x6548\n.FILL x006C\n.FILL 0").io.out, "Hel")
        m = run("IN\nHALT", "q")
        self.assertEqual((m.regs[0], m.io.out[-2:]), (ord("q"), "q\n"))

    def test_device_registers(self):
        m = run("W LDI R0, KS\nBRzp W\nLDI R0, KD\nD LDI R1, DS\nBRzp D\nSTI R0, DD\nLDI R2, KS\nSTI R2, MC\n"
                "KS .FILL xFE00\nKD .FILL xFE02\nDS .FILL xFE04\nDD .FILL xFE06\nMC .FILL xFFFE", "k")
        self.assertEqual((m.io.out, m.regs[2], m.halted), ("k", 0, True))


class Problems(unittest.TestCase):
    def fails(self, body, kind, text):
        m = machine(body)
        with self.assertRaises(kind) as caught:
            for _ in range(100):
                m.step()
        self.assertIn(text, str(caught.exception))
        return m

    def test_faults_leave_the_machine_where_it_was(self):
        m = self.fails("ADD R0, R0, #1", Fault, "nothing was loaded")
        self.assertEqual((m.pc, m.steps), (0x3001, 1))
        m = self.fails("RTI", Fault, "privilege")
        self.assertEqual(m.pc, 0x3000)
        self.fails("TRAP x26", Fault, "no service routine")
        self.fails("L BR L", Fault, "infinite loop")
        m = machine(".FILL xD000")
        self.assertRaises(Suspicious, m.step)
        with self.assertRaisesRegex(Fault, "illegal opcode"):
            m.step()

    def test_running_into_data_warns_once(self):
        m = self.fails("ADD R0, R0, #1\nX .FILL x1021\nHALT", Suspicious, "holds data")
        m.step()
        self.assertEqual(m.regs[0], 2)

    def test_overwritten_r7(self):
        self.fails('JSR S\nHALT\nS LEA R0, M\nPUTS\nRET\nM .STRINGZ "x"', Suspicious, "The PUTS at x3003 overwrote R7")
        self.fails("JSR A\nHALT\nA JSR B\nRET\nB RET", Suspicious, "JSR B at x3002 overwrote R7")
        self.fails("RET", Suspicious, "no subroutine call active")

    def test_saved_r7_and_recursion_do_not_warn(self):
        m = run("LD R6, SP\nAND R0, R0, #0\nADD R0, R0, #5\nJSR SUM\nHALT\nSP .FILL xFE00\n"
                "SUM ADD R6, R6, #-2\nSTR R7, R6, #0\nSTR R0, R6, #1\nADD R0, R0, #0\nBRz OUT1\nADD R0, R0, #-1\nJSR SUM\n"
                "LDR R1, R6, #1\nADD R2, R2, R1\nOUT1 LDR R7, R6, #0\nADD R6, R6, #2\nRET")
        self.assertEqual((m.regs[2], m.depth), (15, 0))


class Undo(unittest.TestCase):
    def test_back_restores_everything(self):
        for edition in (2, 3):
            m = machine("LEA R1, H\nSTI R1, V\nW LDI R0, K\nBRzp W\nLDI R0, D\nTRAP x30\nGETC\nST R0, V\nHALT\n"
                        "V .FILL x30\nK .FILL xFE00\nD .FILL xFE02\nH ADD R3, R3, #1\n"
                        + ("RET" if edition == 2 else "RTI"), "ab", edition)

            def state():
                return (m.pc, m.psr, m.regs[:], m.mem[:], bytes(m.kind), m.key, m.frames, m.halted, list(m.io.keys))
            states = [state()]
            while not m.halted:
                m.step()
                states.append(state())
            self.assertEqual(m.regs[0], ord("b"))
            while len(states) > 1:
                states.pop()
                self.assertTrue(m.back())
                self.assertTrue(state() == states[-1])
            self.assertFalse(m.back())


class Assembler(unittest.TestCase):
    def errors(self, text):
        with self.assertRaises(AsmError) as caught:
            assemble(text)
        return caught.exception.errors

    def one(self, body, text):
        errors = self.errors(".ORIG x3000\n%s\n.END" % body)
        self.assertEqual(len(errors), 1, errors)
        self.assertEqual(errors[0][0], 2)
        self.assertIn(text, errors[0][1])

    def test_mistakes(self):
        self.one("ADD R0, R0, #16", "16 does not fit in the 5-bit immediate, which holds -16 to 15")
        self.one("LDR R0, R1, #32", "6-bit offset")
        self.one("ADD R0, R0", "takes 3 operands but has 2")
        self.one("ADD R0, R8, #1", "expected a register R0-R7 but found 'R8'")
        self.one("LD R0, NOPE", "label 'NOPE' is not defined")
        self.one("MUL R0, R1, R2", "'MUL' is not an LC-3 instruction")
        self.one("LOOP ADDD R0, R1, R2", "'ADDD' is not an LC-3 instruction or directive (did you mean ADD?)")
        self.one(".STRNGZ \"x\"", "did you mean .STRINGZ?")
        self.one(".FOO", "'.FOO' is not")
        self.one('.STRINGZ "abc', "closing quote")
        self.one(".STRINGZ abc", "double quotes")
        self.one(".BLKW LEN", ".BLKW needs one number")
        self.one(".BLKW 0", "does not fit")
        self.one(".FILL 70000", "16-bit word")
        self.one(".FILL", ".FILL needs one")
        self.one("TRAP x100", "8-bit trap vector")
        self.one("R3 ADD R0, R0, #1", "is a register")
        self.one("LD R0, FAR\n.BLKW 300\nFAR .FILL 1", "'FAR' is 300 words away")
        self.one(".BLKW xFFFF", "past the end of memory")

    def test_reports_every_error_and_missing_orig(self):
        self.assertEqual([n for n, _ in self.errors(".ORIG x3000\nLD R0, A\nHALT\nA .FILL 1\na .FILL 2\nJSR B\n.END")], [5, 6])
        self.assertIn("before .ORIG", self.errors("ADD R0, R0, #1\nHALT")[0][1])
        self.assertEqual(len(self.errors("; nothing")), 1)
        self.assertIn("overlaps", self.errors(".ORIG x3000\nHALT\n.END\n.ORIG x3000\nHALT\n.END")[0][1])

    def test_syntax_variants(self):
        p = assemble(".orig x3000\nloop: add r0 r0 #1 ; c\nLOOP2\n\n brnzp Loop\n.fill LOOP2\n.end\ngarbage here")
        self.assertEqual([p.words[a][0] for a in range(0x3000, 0x3003)], [0x1021, 0x0FFE, 0x3001])
        self.assertEqual(assemble(".ORIG x3000\nHALT").warnings, [(2, "missing .END")])


class Files(unittest.TestCase):
    def load(self, name, data):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, name)
            with open(path, "wb") as handle:
                handle.write(data)
            return load_file(path)

    def test_formats(self):
        expected = {0x3000: 0x1021, 0x3001: 0xF025}
        for name, data in (
                ("a.obj", b"\x30\x00\x10\x21\xf0\x25"),
                ("a.bin", b"0011 0000 0000 0000 ; origin\r\n\r\n; note\r\n0001000000100001\r\n1111 0000 0010 0101\r\n"),
                ("a.hex", b"3000\n1021\nxF025\n"),
                ("a.asm", ".ORIG x3000\r\nADD R0,R0,#1\r\nHALT\r\n.END\r\n".encode("utf-16")),
                ("b.asm", ".ORIG x3000\nADD R0,R0,#1\nHALT\n.END\n".encode("utf-8-sig"))):
            p = self.load(name, data)
            self.assertEqual((p.start, {a: w for a, (w, _) in p.words.items()}), (0x3000, expected), name)
        self.assertEqual(self.load("a.bin", b"0011000000000000\n;x\n1111000000100101").lines, {0x3000: 3})
        with self.assertRaisesRegex(AsmError, ":2: expected 16 binary digits"):
            self.load("a.bin", b"0011000000000000\n1111")


class Commands(unittest.TestCase):
    SUM = os.path.join(ROOT, "examples", "sum.asm")

    def session(self, *commands, path=SUM):
        """Run commands and return (debugger, output of the last one)."""
        console = Console()
        debugger = Debugger(Machine(load_file(path), console), console, color=False)
        for command in commands:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                debugger.command(command)
        return debugger, out.getvalue()

    def test_step_next_finish_and_repeat(self):
        lost = os.path.join(ROOT, "examples", "lost_r7.asm")
        self.assertEqual(self.session("s 2", "")[0].machine.steps, 4)
        self.assertEqual(self.session("s", "bt", path=lost)[1].count("called from x3000"), 1)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "a.asm")
            with open(path, "w") as handle:
                handle.write(".ORIG x3000\nJSR S\nHALT\nS JSR T\nHALT\nT ADD R0,R0,#1\nHALT\n.END")
            self.assertEqual(self.session("n", path=path)[0].machine.steps, 4)
            with open(path, "w") as handle:
                handle.write(".ORIG x3000\nJSR S\nHALT\nS ADD R0,R0,#1\nADD R0,R0,#1\nRET\n.END")
            self.assertEqual(self.session("n", path=path)[0].machine.pc, 0x3001)
            self.assertEqual(self.session("s", "s", "f", path=path)[0].machine.pc, 0x3001)

    def test_breakpoints(self):
        debugger, out = self.session("break LOOP if R2 == 2", "c")
        self.assertIn("Breakpoint 1 at x3003 (LOOP)", out)
        self.assertEqual(debugger.machine.regs[2], 2)
        self.assertEqual(self.session("br 11", "c")[0].machine.pc, 0x3008)
        self.assertIn("halted", self.session("br LOOP", "d 1", "c")[1])
        self.assertIn("don't know what 'NOPE' is", self.session("br NOPE")[1])
        self.assertIn("(LOOP) if R2 == 2", self.session("br LOOP if R2 == 2", "i")[1])

    def test_watch(self):
        self.assertIn("SUM changed from x0000 (0) to x002A (42) at x3008", self.session("w SUM", "c")[1])
        self.assertIn("R3 changed from x0000 (0) to x0003 (3)", self.session("w R3", "c")[1])

    def test_views_and_changes(self):
        self.assertIn("x000A      10", self.session("mem LIST 4")[1])
        self.assertIn("'Sum stored.\\n'", self.session("string DONE")[1])
        self.assertIn("x3014  12308", self.session("print DONE + 1")[1])
        self.assertIn("x0005  5", self.session("p [COUNT]")[1])
        debugger, _ = self.session("set R0 #-5", "set COUNT 1", "set CC n", "until 11")
        self.assertEqual((debugger.machine.regs[0], debugger.machine.pc), (3, 0x3008))
        self.assertIn("COUNT", self.session("symbols")[1])
        self.assertIn("BRp LOOP", self.session("dis x3000 8")[1])

    def test_back_and_reset(self):
        debugger, _ = self.session("c", "back 3")
        self.assertEqual((debugger.machine.pc, debugger.machine.halted), (0x3009, False))
        self.assertEqual(self.session("s 5", "reset")[0].machine.steps, 0)

    def test_reload_moves_breakpoints_with_labels(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "a.asm")
            with open(path, "w") as handle:
                handle.write(".ORIG x3000\nX HALT\n.END")
            debugger, _ = self.session("br X", path=path)
            with open(path, "w") as handle:
                handle.write(".ORIG x3000\nNOP\nX HALT\n.END")
            with contextlib.redirect_stdout(io.StringIO()):
                debugger.command("reload")
            self.assertEqual(debugger.breaks[0].addr, 0x3001)
            with open(path, "w") as handle:
                handle.write(".ORIG x3000\nBAD R0\n.END")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                debugger.command("reload")
            self.assertIn("Still using the previous version", out.getvalue())

    def test_every_command_survives_bad_arguments(self):
        names = [name[3:] for name in dir(Debugger) if name.startswith("do_")]
        for name in names:
            for args in ("", "zzz", "0", "-1", "R0 zzz", "xFFFF 5", "[", "99999999"):
                with self.subTest(name=name, args=args):
                    self.session("%s %s" % (name, args))


class CommandLine(unittest.TestCase):
    def lc3(self, source, *args, keys=""):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "p.asm")
            with open(path, "w") as handle:
                handle.write(source)
            return subprocess.run([sys.executable, os.path.join(ROOT, "lc3dbg.py"), path, *args],
                                  input=keys, capture_output=True, text=True, timeout=60)

    def test_run_mode(self):
        echo = ".ORIG x3000\nGETC\nOUT\nHALT\n.END"
        done = self.lc3(echo, "--run", keys="k")
        self.assertEqual((done.returncode, done.stdout), (0, "k\n"))
        self.assertEqual(self.lc3(echo, "--run").returncode, 2)
        loop = ".ORIG x3000\nL ADD R0,R0,#1\nBR L\n.END"
        self.assertEqual(self.lc3(loop, "--run", "--max-steps", "50").returncode, 3)
        poll = ".ORIG x3000\nL LDI R0,K\nBR L\nK .FILL xFE00\n.END"
        self.assertEqual(self.lc3(poll, "--run").returncode, 2)
        bad = self.lc3(".ORIG x3000\nADD R0\n.END", "--run")
        self.assertEqual(bad.returncode, 1)
        self.assertIn("p.asm:2: ADD takes 3", bad.stderr)

    def test_debugger_over_a_pipe(self):
        done = self.lc3(".ORIG x3000\nGETC\nHALT\n.END", keys="input A\nc\np R0\nq\n")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("x0041  65", done.stdout)

    def test_random_start_is_repeatable(self):
        a, b = (machine("HALT", seed=7) for _ in range(2))
        self.assertTrue(a.regs == b.regs and a.mem == b.mem and any(a.regs))


if __name__ == "__main__":
    unittest.main()
