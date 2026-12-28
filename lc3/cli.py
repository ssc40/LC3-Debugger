"""Command line entry point."""

import argparse
import random
import sys

from .assembler import AsmError, decode_text, load_file
from .console import Console, Interrupted, NoInput
from .debugger import Debugger
from .isa import hex4
from .machine import Fault, Machine, Suspicious


def run_through(machine, console, max_steps):
    """Run without the debugger. Problems go to stderr; the exit status says how it ended."""
    def complain(text):
        console.end_line()
        print(text, file=sys.stderr, flush=True)

    with console.running():
        while not machine.halted:
            if machine.steps >= max_steps:
                complain("Stopped after %d instructions at %s. Is there an infinite loop? "
                         "Use --max-steps to allow more." % (max_steps, hex4(machine.pc)))
                return 3
            if console.interrupted:
                complain("Interrupted at %s." % hex4(machine.pc))
                return 130
            try:
                machine.step()
            except Suspicious as problem:
                complain("Warning: %s" % problem)
            except Fault as problem:
                complain("Stopped: %s" % problem)
                return 2
            except NoInput:
                complain("Stopped: the program is waiting for a key but the input has ended.")
                return 2
            except Interrupted:
                pass
    console.end_line()
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="lc3dbg", description="Debug LC-3 programs in the terminal.")
    parser.add_argument("file", help=".asm source, .bin or .hex text, or .obj from lc3as")
    parser.add_argument("--run", action="store_true", help="run to HALT without the debugger")
    parser.add_argument("--check", action="store_true", help="only report assembly errors")
    parser.add_argument("--input", metavar="FILE", help="take the program's keyboard input from FILE")
    parser.add_argument("--edition", type=int, choices=(2, 3), default=2,
                        help="textbook edition to follow (default 2, matching the ECE 120 handout)")
    parser.add_argument("--random", metavar="SEED", nargs="?", const=-1, type=int,
                        help="start with random registers and memory, to expose missing initialisation")
    parser.add_argument("--max-steps", type=int, default=10000000, help="instruction limit for --run")
    args = parser.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    try:
        program = load_file(args.file)
        preset = ""
        if args.input:
            with open(args.input, "rb") as handle:
                preset = decode_text(handle.read()).replace("\r\n", "\n")
    except AsmError as problem:
        print(problem, file=sys.stderr)
        return 1
    except OSError as problem:
        print("Cannot open %s: %s" % (problem.filename, problem.strerror), file=sys.stderr)
        return 1
    for line, message in program.warnings:
        print("%s:%d: warning: %s" % (args.file, line, message), file=sys.stderr)
    if args.check:
        print("%s: OK, %d words from %s" % (args.file, len(program.words), hex4(program.start)))
        return 0

    seed = args.random
    if seed == -1:
        seed = random.randrange(100000)
        print("Random start, seed %d (repeat with --random %d)" % (seed, seed), file=sys.stderr)
    console = Console(preset)
    machine = Machine(program, console, args.edition, seed)
    if args.run:
        return run_through(machine, console, args.max_steps)
    Debugger(machine, console).loop()
    return 0
