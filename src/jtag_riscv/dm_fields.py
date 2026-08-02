# This file is part of the sigrokdecode-jtag-riscv project.
# SPDX-License-Identifier: BSD-3-Clause

'''Bit-level decode of the Debug Module registers.'''

from .dm_regs import (
    DM_ABSTRACTAUTO, DM_ABSTRACTCS, DM_COMMAND, DM_DMCONTROL, DM_DMSTATUS,
    DM_HARTINFO, DM_SBCS,
)


class Field:
    '''One bit field, `[hi:lo]` inclusive and LSB-numbered.'''

    __slots__ = ('lo', 'hi', 'name', 'values', 'hex')

    def __init__(self, lo, hi, name, values=None, hex=False):
        self.lo, self.hi, self.name = lo, hi, name
        self.values = values            # optional value -> text mapping
        self.hex = hex

    def extract(self, word):
        return (word >> self.lo) & ((1 << (self.hi - self.lo + 1)) - 1)

    def render(self, word):
        '''Field as `(lo, hi, text)`, or None when it is zero.'''
        v = self.extract(word)
        if v == 0:
            return None
        if self.hi == self.lo:
            return (self.lo, self.hi, self.name)        # a set flag
        if self.values and v in self.values:
            return (self.lo, self.hi, '%s=%s' % (self.name, self.values[v]))
        fmt = '%s=0x%x' if self.hex else '%s=%d'
        return (self.lo, self.hi, fmt % (self.name, v))


# --- abstract command register numbering ------------------------------------

GPR_NAMES = (
    'zero', 'ra', 'sp', 'gp', 'tp', 't0', 't1', 't2',
    's0', 's1', 'a0', 'a1', 'a2', 'a3', 'a4', 'a5',
    'a6', 'a7', 's2', 's3', 's4', 's5', 's6', 's7',
    's8', 's9', 's10', 's11', 't3', 't4', 't5', 't6',
)

# CSRs a debugger would typically touch. Others prints as csr@0xnnn.
CSR_NAMES = {
    0x300: 'mstatus', 0x301: 'misa', 0x304: 'mie', 0x305: 'mtvec',
    0x340: 'mscratch', 0x341: 'mepc', 0x342: 'mcause', 0x343: 'mtval',
    0x344: 'mip',
    0x7a0: 'tselect', 0x7a1: 'tdata1', 0x7a2: 'tdata2', 0x7a3: 'tdata3',
    0x7b0: 'dcsr', 0x7b1: 'dpc', 0x7b2: 'dscratch0', 0x7b3: 'dscratch1',
    0xf11: 'mvendorid', 0xf12: 'marchid', 0xf13: 'mimpid', 0xf14: 'mhartid',
}


def abstract_reg_name(regno):
    '''Name the register an abstract command addresses.'''
    if regno < 0x1000:
        return CSR_NAMES.get(regno, 'csr@0x%03x' % regno)
    if regno < 0x1020:
        return GPR_NAMES[regno - 0x1000]
    if regno < 0x1040:
        return 'f%d' % (regno - 0x1020)
    return 'reg@0x%04x' % regno


# --- register layouts -------------------------------------------------------

DMCONTROL_FIELDS = (
    Field(0, 0, 'dmactive'),
    Field(1, 1, 'ndmreset'),
    Field(2, 2, 'clrresethaltreq'),
    Field(3, 3, 'setresethaltreq'),
    Field(4, 4, 'clrkeepalive'),
    Field(5, 5, 'setkeepalive'),
    # hartsel occupies [25:6] but is split; handled in _dmcontrol().
    Field(26, 26, 'hasel'),
    Field(27, 27, 'ackunavail'),
    Field(28, 28, 'ackhavereset'),
    Field(29, 29, 'hartreset'),
    Field(30, 30, 'resumereq'),
    Field(31, 31, 'haltreq'),
)

DMSTATUS_FIELDS = (
    Field(0, 3, 'version', {2: '0.13', 3: '1.0'}),
    Field(4, 4, 'confstrptrvalid'),
    Field(5, 5, 'hasresethaltreq'),
    Field(6, 6, 'authbusy'),
    Field(7, 7, 'authenticated'),
    Field(8, 8, 'anyhalted'),
    Field(9, 9, 'allhalted'),
    Field(10, 10, 'anyrunning'),
    Field(11, 11, 'allrunning'),
    Field(12, 12, 'anyunavail'),
    Field(13, 13, 'allunavail'),
    Field(14, 14, 'anynonexistent'),
    Field(15, 15, 'allnonexistent'),
    Field(16, 16, 'anyresumeack'),
    Field(17, 17, 'allresumeack'),
    Field(18, 18, 'anyhavereset'),
    Field(19, 19, 'allhavereset'),
    Field(22, 22, 'impebreak'),
    Field(23, 23, 'stickyunavail'),
    Field(24, 24, 'ndmresetpending'),
)

HARTINFO_FIELDS = (
    Field(0, 11, 'dataaddr', hex=True),
    Field(12, 15, 'datasize'),
    Field(16, 16, 'dataaccess'),
    Field(20, 23, 'nscratch'),
)

CMDERR = {
    1: 'busy', 2: 'not supported', 3: 'exception',
    4: 'halt/resume', 5: 'bus', 7: 'other',
}

ABSTRACTCS_FIELDS = (
    Field(0, 3, 'datacount'),
    Field(8, 10, 'cmderr', CMDERR),
    Field(11, 11, 'relaxedpriv'),
    Field(12, 12, 'busy'),
    Field(24, 28, 'progbufsize'),
)

ABSTRACTAUTO_FIELDS = (
    Field(0, 11, 'autoexecdata', hex=True),
    Field(16, 31, 'autoexecprogbuf', hex=True),
)

SBERROR = {
    1: 'timeout', 2: 'bad address', 3: 'alignment', 4: 'bad size', 7: 'other',
}

SBCS_FIELDS = (
    Field(0, 0, 'sbaccess8'),
    Field(1, 1, 'sbaccess16'),
    Field(2, 2, 'sbaccess32'),
    Field(3, 3, 'sbaccess64'),
    Field(4, 4, 'sbaccess128'),
    Field(5, 11, 'sbasize'),
    Field(12, 14, 'sberror', SBERROR),
    Field(15, 15, 'sbreadondata'),
    Field(16, 16, 'sbautoincrement'),
    Field(17, 19, 'sbaccess'),
    Field(20, 20, 'sbreadonaddr'),
    Field(21, 21, 'sbbusy'),
    Field(22, 22, 'sbbusyerror'),
    Field(29, 31, 'sbversion'),
)


def _simple(fields):
    def decode(word):
        return [r for r in (f.render(word) for f in fields) if r]
    return decode


def _dmcontrol(word):
    out = _simple(DMCONTROL_FIELDS)(word)
    # hartsel is {hartselhi[15:6], hartsello[25:16]} - contiguous in the
    # register, but the halves are the other way round.
    hartsel = (((word >> 6) & 0x3ff) << 10) | ((word >> 16) & 0x3ff)
    if hartsel:
        out.append((6, 25, 'hartsel=%d' % hartsel))
    return sorted(out)


AARSIZE = {2: 32, 3: 64, 4: 128}


def _command(word):
    '''Abstract command: the layout of [23:0] depends on cmdtype.'''
    cmdtype = (word >> 24) & 0xff

    if cmdtype == 0:                                    # access register
        out = [(0, 15, 'regno=%s' % abstract_reg_name(word & 0xffff))]
        for bit, name in ((16, 'write'), (17, 'transfer'),
                          (18, 'postexec'), (19, 'aarpostincrement')):
            if (word >> bit) & 1:
                out.append((bit, bit, name))
        aarsize = (word >> 20) & 7
        out.append((20, 22, 'aarsize=%s' % AARSIZE.get(aarsize, aarsize)))
        out.append((24, 31, 'access_register'))
        return out

    if cmdtype == 2:                                    # access memory
        out = []
        if (word >> 16) & 1:
            out.append((16, 16, 'write'))
        aamsize = (word >> 20) & 7
        out.append((20, 22, 'aamsize=%s' % AARSIZE.get(aamsize, aamsize)))
        for bit, name in ((19, 'aampostincrement'), (23, 'aamvirtual')):
            if (word >> bit) & 1:
                out.append((bit, bit, name))
        out.append((24, 31, 'access_memory'))
        return sorted(out)

    if cmdtype == 1:
        return [(24, 31, 'quick_access')]
    return [(24, 31, 'cmdtype=%d' % cmdtype)]


# Registers whose contents we can take apart, by DMI address.
DECODERS = {
    DM_DMCONTROL: _dmcontrol,
    DM_DMSTATUS: _simple(DMSTATUS_FIELDS),
    DM_HARTINFO: _simple(HARTINFO_FIELDS),
    DM_ABSTRACTCS: _simple(ABSTRACTCS_FIELDS),
    DM_COMMAND: _command,
    DM_ABSTRACTAUTO: _simple(ABSTRACTAUTO_FIELDS),
    DM_SBCS: _simple(SBCS_FIELDS),
}


def decode(address, word):
    '''Fields set in `word`, as `(lo, hi, text)` in ascending bit order.

    Empty when the register has no layout here or no field is set.
    '''
    decoder = DECODERS.get(address)
    if decoder is None:
        return []
    # Ascending, because callers lay these out as annotation sub-spans and
    # JTAG shifts LSB first: bit order is time order.
    return sorted(decoder(word))


# A debugger spends most of a capture polling a handful of registers for the
# same handful of values, so each (address, word) pair is summarised once.
_SUMMARIES = {}
_SUMMARY_LIMIT = 4096


def summarise(address, word):
    '''One-line field summary, most significant field first (spec order).'''
    key = (address, word)
    if key in _SUMMARIES:
        return _SUMMARIES[key]

    fields = decode(address, word)
    text = ', '.join(t for _lo, _hi, t in reversed(fields)) if fields else None
    if len(_SUMMARIES) < _SUMMARY_LIMIT:
        _SUMMARIES[key] = text
    return text
