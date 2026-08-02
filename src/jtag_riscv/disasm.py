# This file is part of the sigrokdecode-jtag-riscv project.
# SPDX-License-Identifier: BSD-3-Clause

'''RISC-V disassembly of Debug Module program buffer words, via capstone.

capstone is a hard dependency of this package, but it is imported lazily and
every entry point degrades to a plain hex rendering when the import fails:
libsigrokdecode embeds its own Python interpreter, which is not necessarily
the one this package was pip-installed into.
'''

# Cache one capstone engine per XLEN; None marks "capstone unusable".
_ENGINES = {}
_IMPORT_ERROR = None


def _engine(xlen):
    global _IMPORT_ERROR

    if xlen in _ENGINES:
        return _ENGINES[xlen]

    try:
        import capstone
        base = capstone.CS_MODE_RISCV64 if xlen == 64 else capstone.CS_MODE_RISCV32
        # RISCVC so that a word holding two packed 16-bit compressed
        # instructions decodes as both of them.
        engine = capstone.Cs(capstone.CS_ARCH_RISCV, base | capstone.CS_MODE_RISCVC)
    except Exception as e:      # ImportError, or a capstone without RISC-V.
        _IMPORT_ERROR = '%s: %s' % (type(e).__name__, e)
        engine = None

    _ENGINES[xlen] = engine
    return engine


def available(xlen=32):
    '''True if capstone can disassemble for this XLEN.'''
    return _engine(xlen) is not None


def unavailable_reason():
    '''Why disassembly is unavailable, or None once it has worked.'''
    return _IMPORT_ERROR


def disassemble(word, xlen=32):
    '''Disassemble one 32-bit program buffer word.

    Returns a list of 'mnemonic operands' strings:
      - one entry for a 32-bit instruction
      - two for a pair of packed 16-bit compressed instructions
      - empty list when capstone is unavailable or the word decodes to nothing.
    '''
    engine = _engine(xlen)
    if engine is None:
        return []

    try:
        insns = list(engine.disasm((word & 0xffffffff).to_bytes(4, 'little'), 0))
    except Exception:
        return []

    out = []
    for i in insns:
        out.append('%s %s' % (i.mnemonic, i.op_str) if i.op_str else i.mnemonic)
    return out


# Program buffers are reloaded with the same instructions over and over, so
# each distinct word is rendered once. Bounded; past the limit it just stops
# caching rather than growing with the capture.
_RENDERED = {}
_RENDER_LIMIT = 4096


def format_word(word, xlen=32):
    '''Render a program buffer word.'''
    key = (word, xlen)
    if key in _RENDERED:
        return _RENDERED[key]

    insns = disassemble(word, xlen)
    if insns:
        text = '0x%08x  %s' % (word, '; '.join(insns))
    else:
        text = '0x%08x' % word
    if len(_RENDERED) < _RENDER_LIMIT:
        _RENDERED[key] = text
    return text
