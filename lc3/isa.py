"""Bit-level helpers, the disassembler, and names shared by the other modules."""

TRAPS = {0x20: "GETC", 0x21: "OUT", 0x22: "PUTS", 0x23: "IN", 0x24: "PUTSP", 0x25: "HALT"}

KBSR, KBDR, DSR, DDR, MCR = 0xFE00, 0xFE02, 0xFE04, 0xFE06, 0xFFFE
DEVICES = {KBSR: "KBSR", KBDR: "KBDR", DSR: "DSR", DDR: "DDR", MCR: "MCR"}


def sext(value, bits):
    """Sign-extend the low `bits` bits of value to a 16-bit word."""
    value &= (1 << bits) - 1
    if value >> (bits - 1):
        value -= 1 << bits
    return value & 0xFFFF


def signed(word):
    return word - 0x10000 if word & 0x8000 else word


def hex4(word):
    return "x%04X" % word


def pc_target(addr, word):
    """Address a PC-relative instruction at `addr` refers to, or None."""
    op = word >> 12
    if op in (0x0, 0x2, 0x3, 0xA, 0xB, 0xE):
        return (addr + 1 + sext(word, 9)) & 0xFFFF
    if op == 0x4 and word & 0x800:
        return (addr + 1 + sext(word, 11)) & 0xFFFF
    return None


def disassemble(addr, word, names=None):
    """Text of the instruction `word` at `addr`. `names` maps address to label."""
    names = names or {}
    op = word >> 12
    dr, sr1, sr2 = (word >> 9) & 7, (word >> 6) & 7, word & 7
    target = pc_target(addr, word)
    where = names.get(target) or (hex4(target) if target is not None else "")
    if op == 0x0:
        if dr == 0:
            return "NOP"
        flags = "".join(c for c, bit in (("n", 4), ("z", 2), ("p", 1)) if dr & bit)
        return "BR%s %s" % (flags, where)
    if op in (0x1, 0x5):
        name = "ADD" if op == 0x1 else "AND"
        if word & 0x20:
            return "%s R%d, R%d, #%d" % (name, dr, sr1, signed(sext(word, 5)))
        return "%s R%d, R%d, R%d" % (name, dr, sr1, sr2)
    if op in (0x2, 0x3, 0xA, 0xB, 0xE):
        name = {0x2: "LD", 0x3: "ST", 0xA: "LDI", 0xB: "STI", 0xE: "LEA"}[op]
        return "%s R%d, %s" % (name, dr, where)
    if op in (0x6, 0x7):
        return "%s R%d, R%d, #%d" % ("LDR" if op == 0x6 else "STR", dr, sr1, signed(sext(word, 6)))
    if op == 0x4:
        return "JSR " + where if word & 0x800 else "JSRR R%d" % sr1
    if op == 0x8:
        return "RTI"
    if op == 0x9:
        return "NOT R%d, R%d" % (dr, sr1)
    if op == 0xC:
        return "RET" if sr1 == 7 else "JMP R%d" % sr1
    if op == 0xF:
        return TRAPS.get(word & 0xFF, "TRAP x%02X" % (word & 0xFF))
    return "(illegal opcode 1101)"
