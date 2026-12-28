"""Two-pass LC-3 assembler, plus loaders for .obj, .bin and .hex files."""

import difflib
import re

from .isa import hex4

CODE, DATA = 1, 2  # what a memory word was loaded as


class AsmError(Exception):
    """One or more problems in a source file. `errors` is a list of (line, message)."""

    def __init__(self, path, errors, source=()):
        self.path, self.errors, self.source = path, sorted(errors), source
        super().__init__(self.format())

    def format(self):
        out = []
        for line, message in self.errors:
            out.append("%s:%d: %s" % (self.path, line, message) if line else "%s: %s" % (self.path, message))
            if 0 < line <= len(self.source):
                out.append("    " + self.source[line - 1].strip())
        return "\n".join(out)


class Program:
    def __init__(self, path):
        self.path = path
        self.start = 0x3000
        self.words = {}     # address -> (word, CODE or DATA)
        self.symbols = {}   # upper-case label -> address
        self.names = {}     # address -> label as written
        self.lines = {}     # address -> source line number
        self.source = []    # source lines
        self.warnings = []


class Problem(Exception):
    pass


ZERO_OPERAND = {
    "RET": 0xC1C0, "RTI": 0x8000, "NOP": 0x0000, "GETC": 0xF020, "OUT": 0xF021, "PUTC": 0xF021,
    "PUTS": 0xF022, "IN": 0xF023, "PUTSP": 0xF024, "HALT": 0xF025,
}
PC9 = {"LD": 0x2000, "ST": 0x3000, "LDI": 0xA000, "STI": 0xB000, "LEA": 0xE000}
OPERANDS = {
    "ADD": 3, "AND": 3, "NOT": 2, "LDR": 3, "STR": 3, "JMP": 1, "JSRR": 1, "JSR": 1, "TRAP": 1,
}
DIRECTIVES = {".ORIG", ".FILL", ".BLKW", ".STRINGZ", ".END"}
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "e": "\x1b", "\\": "\\", '"': '"'}
TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|[^\s,:;"]+|[\s,:]+|;.*|"')


def tokenize(line):
    tokens = []
    for text in TOKEN.findall(line):
        if text[0] == ";":
            break
        if text == '"':
            raise Problem("string is missing its closing quote")
        if not text.strip(" \t\r\n\f\v,:"):
            continue
        tokens.append(text)
    return tokens


def unescape(text):
    return re.sub(r"\\(.)", lambda m: ESCAPES.get(m.group(1), m.group(0)), text)


def is_register(token):
    return re.fullmatch(r"[Rr][0-7]", token) is not None


def parse_number(token):
    """Value of #10, 10, -10, x1F, 0x1F, x-1F or b101, else None."""
    match = re.fullmatch(r"#?([+-]?)(\d+)", token)
    if match:
        value = int(match.group(2))
        return -value if match.group(1) == "-" else value
    match = re.fullmatch(r"#?(-?)0?[xX](-?)([0-9a-fA-F]+)", token)
    if match:
        value = int(match.group(3), 16)
        return -value if match.group(1) or match.group(2) else value
    match = re.fullmatch(r"(-?)0?[bB]([01]+)", token)
    if match:
        value = int(match.group(2), 2)
        return -value if match.group(1) else value
    return None


def branch_bits(op):
    """nzp bits for BR, BRn, BRzp and so on, or None if op is not a branch."""
    match = re.fullmatch(r"BR([NZP]*)", op)
    if not match or len(set(match.group(1))) != len(match.group(1)):
        return None
    flags = match.group(1) or "NZP"
    return sum(bit for flag, bit in (("N", 4), ("Z", 2), ("P", 1)) if flag in flags)


def is_operation(token):
    op = token.upper()
    return (op in OPERANDS or op in PC9 or op in ZERO_OPERAND or op in DIRECTIVES
            or branch_bits(op) is not None)


def suggest(word, choices):
    close = difflib.get_close_matches(word.upper(), choices, n=1, cutoff=0.6)
    return " (did you mean %s?)" % close[0] if close else ""


def unknown_operation(tokens):
    bad = tokens[0]
    if len(tokens) > 2 and bad[0] != "." and not is_register(tokens[1]) and parse_number(tokens[1]) is None:
        bad = tokens[1]  # more likely a label followed by a misspelt instruction
    known = sorted(set(OPERANDS) | set(PC9) | set(ZERO_OPERAND) | DIRECTIVES | {"BR", "BRn", "BRz", "BRp"})
    return "'%s' is not an LC-3 instruction or directive%s" % (bad, suggest(bad, known))


def register(token):
    if not is_register(token):
        raise Problem("expected a register R0-R7 but found '%s'" % token)
    return int(token[1])


def in_range(value, low, high, what):
    if not low <= value <= high:
        raise Problem("%d does not fit in %s, which holds %d to %d" % (value, what, low, high))
    return value


def immediate(token, bits, what):
    value = parse_number(token)
    if value is None:
        raise Problem("expected a number for %s but found '%s'" % (what, token))
    limit = 1 << (bits - 1)
    return in_range(value, -limit, limit - 1, what) & ((1 << bits) - 1)


def find_label(token, symbols):
    if token.upper() in symbols:
        return symbols[token.upper()]
    if is_register(token) or token[0] == '"':
        raise Problem("expected a label but found %s" % token)
    raise Problem("label '%s' is not defined%s" % (token, suggest(token, list(symbols))))


def offset(token, addr, bits, symbols):
    """PC-relative offset field for a label, or for a plain number used as the offset itself."""
    if token.upper() not in symbols and parse_number(token) is not None:
        return immediate(token, bits, "the %d-bit PC offset" % bits)
    distance = find_label(token, symbols) - (addr + 1)
    limit = 1 << (bits - 1)
    if not -limit <= distance < limit:
        raise Problem("'%s' is %d words away, but this instruction only reaches %d to %d"
                      % (token, distance, -limit, limit - 1))
    return distance & ((1 << bits) - 1)


def encode(op, args, addr, symbols):
    flags = branch_bits(op)
    want = 0 if op in ZERO_OPERAND else 1 if flags is not None else 2 if op in PC9 else OPERANDS[op]
    if len(args) != want:
        raise Problem("%s takes %d operand%s but has %d" % (op, want, "" if want == 1 else "s", len(args)))
    if op in ZERO_OPERAND:
        return ZERO_OPERAND[op]
    if flags is not None:
        return flags << 9 | offset(args[0], addr, 9, symbols)
    if op in PC9:
        return PC9[op] | register(args[0]) << 9 | offset(args[1], addr, 9, symbols)
    if op in ("ADD", "AND"):
        base = (0x1000 if op == "ADD" else 0x5000) | register(args[0]) << 9 | register(args[1]) << 6
        if is_register(args[2]):
            return base | register(args[2])
        return base | 0x20 | immediate(args[2], 5, "the 5-bit immediate")
    if op == "NOT":
        return 0x903F | register(args[0]) << 9 | register(args[1]) << 6
    if op in ("LDR", "STR"):
        base = 0x6000 if op == "LDR" else 0x7000
        return base | register(args[0]) << 9 | register(args[1]) << 6 | immediate(args[2], 6, "the 6-bit offset")
    if op == "JMP":
        return 0xC000 | register(args[0]) << 6
    if op == "JSRR":
        return 0x4000 | register(args[0]) << 6
    if op == "JSR":
        return 0x4800 | offset(args[0], addr, 11, symbols)
    value = parse_number(args[0])
    if value is None:
        raise Problem("TRAP needs a vector such as x25, not '%s'" % args[0])
    return 0xF000 | in_range(value, 0, 0xFF, "the 8-bit trap vector")


def number_argument(op, args, low, high):
    if len(args) != 1 or parse_number(args[0]) is None:
        raise Problem("%s needs one number" % op)
    return in_range(parse_number(args[0]), low, high, op)


def assemble(text, path="program.asm"):
    program = Program(path)
    program.source = text.splitlines()
    errors = []
    items = []          # (line number, address, op, args) that produce words
    addr = None         # None until .ORIG, and between .END and a later .ORIG
    started = ended = False

    for number, line in enumerate(program.source, 1):
        try:
            tokens = tokenize(line)
            if not tokens or (ended and tokens[0].upper() != ".ORIG"):
                continue
            label = None
            if not is_operation(tokens[0]):
                if tokens[0][0] == "." or (len(tokens) > 1 and not is_operation(tokens[1])):
                    raise Problem(unknown_operation(tokens))
                label = tokens.pop(0)
            op = tokens[0].upper() if tokens else None
            args = tokens[1:]
            if op == ".ORIG":
                origin = number_argument(op, args, 0, 0xFFFF)
                if addr is not None:
                    program.warnings.append((number, "new .ORIG before the previous block's .END"))
                addr = origin
                if not started:
                    program.start = addr
                started, ended = True, False
                continue
            if addr is None:
                raise Problem("nothing can come before .ORIG (most programs start with .ORIG x3000)")
            if label:
                add_label(program, label, addr)
            if op is None:
                continue
            if op == ".END":
                addr, ended = None, True
                continue
            size = 1
            if op == ".BLKW":
                size = number_argument(op, args, 1, 0xFFFF)
            elif op == ".STRINGZ":
                if len(args) != 1 or args[0][0] != '"':
                    raise Problem('.STRINGZ needs one string in double quotes, like "Hello"')
                size = len(unescape(args[0][1:-1])) + 1
            items.append((number, addr, op, args))
            addr += size
            if addr > 0x10000:
                addr = None
                ended = True
                raise Problem("the program runs past the end of memory (xFFFF)")
        except Problem as problem:
            errors.append((number, str(problem)))
            if addr is not None and "not an LC-3" in str(problem):
                addr += 1  # keep later label addresses sensible
            elif not started and "before .ORIG" in str(problem):
                break       # every following line would repeat this error

    if not started and not errors:
        errors.append((0, "no .ORIG found, so there is nothing to assemble"))
    if started and not ended:
        program.warnings.append((len(program.source), "missing .END"))

    for number, addr, op, args in items:
        try:
            words, kind = [], DATA
            if op == ".FILL":
                if len(args) != 1:
                    raise Problem(".FILL needs one number or label")
                value = None if args[0].upper() in program.symbols else parse_number(args[0])
                if value is None:
                    value = find_label(args[0], program.symbols)
                words = [in_range(value, -0x8000, 0xFFFF, "a 16-bit word") & 0xFFFF]
            elif op == ".BLKW":
                words = [0] * parse_number(args[0])
            elif op == ".STRINGZ":
                words = [ord(c) & 0xFFFF for c in unescape(args[0][1:-1])] + [0]
            else:
                words, kind = [encode(op, args, addr, program.symbols)], CODE
            for i, word in enumerate(words):
                if addr + i in program.words:
                    raise Problem("overlaps line %d at %s" % (program.lines[addr + i], hex4(addr + i)))
                program.words[addr + i] = (word, kind)
                program.lines[addr + i] = number
        except Problem as problem:
            errors.append((number, str(problem)))
    if errors:
        raise AsmError(path, errors, program.source)
    return program


def add_label(program, label, addr):
    if is_register(label):
        raise Problem("'%s' is a register, so it cannot be a label" % label)
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.$]*", label):
        raise Problem("'%s' is not a valid label" % label)
    if re.fullmatch(r"[xX][0-9a-fA-F]+", label):
        raise Problem("'%s' reads as a hex number, so it cannot be a label" % label)
    if label.upper() in program.symbols:
        raise Problem("label '%s' is already defined (labels ignore case)" % label)
    program.symbols[label.upper()] = addr
    program.names.setdefault(addr, label)


def load_words(program, words):
    if not words:
        raise AsmError(program.path, [(0, "file is empty")])
    program.start = words[0]
    if program.start + len(words) - 1 > 0x10000:
        raise AsmError(program.path, [(0, "the program runs past the end of memory (xFFFF)")])
    for i, word in enumerate(words[1:]):
        program.words[program.start + i] = (word, CODE)
    return program


def load_digits(text, path, base):
    """Machine code written as text, one word per line, the first being the load address."""
    program, words, errors = Program(path), [], []
    width = 16 if base == 2 else 4
    for number, line in enumerate(text.splitlines(), 1):
        digits = re.sub(r"\s", "", line.split(";")[0])
        if base == 16:
            digits = re.sub(r"^0?[xX]", "", digits)
        if not digits:
            continue
        try:
            if len(digits) != width:
                raise ValueError
            words.append(int(digits, base))
        except ValueError:
            errors.append((number, "expected %d %s digits" % (width, "binary" if base == 2 else "hex")))
    program.source = text.splitlines()
    if errors:
        raise AsmError(path, errors, program.source)
    load_words(program, words)
    position = 0
    for number, line in enumerate(program.source, 1):
        if line.split(";")[0].strip():
            if position:
                program.lines[program.start + position - 1] = number
            position += 1
    return program


def decode_text(data):
    """Decode a source file. PowerShell's > writes UTF-16, so honour byte order marks."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def load_file(path):
    """Load .asm, .bin (text), .hex (text) or .obj into a Program."""
    with open(path, "rb") as handle:
        data = handle.read()
    lower = path.lower()
    if lower.endswith(".obj"):
        if len(data) % 2:
            raise AsmError(path, [(0, "not an lc3as .obj file (odd number of bytes)")])
        words = [data[i] << 8 | data[i + 1] for i in range(0, len(data), 2)]
        return load_words(Program(path), words)
    if lower.endswith((".bin", ".hex")):
        return load_digits(decode_text(data), path, 2 if lower.endswith(".bin") else 16)
    return assemble(decode_text(data), path)
