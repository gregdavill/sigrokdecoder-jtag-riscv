# This file is part of the libsigrokdecode-riscv-dmi project.
# SPDX-License-Identifier: BSD-3-Clause

'''Test harness: a stub 'sigrokdecode' module plus a synthetic jtag source.'''

import sys
import types
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / 'src'
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


# --- stub sigrokdecode ------------------------------------------------------

class _StubDecoder:
    '''Minimal stand-in for srd.Decoder: records every put().'''

    @property
    def records(self):
        if not hasattr(self, '_records'):
            self._records = []
        return self._records

    def register(self, output_type, **kwargs):
        return output_type

    def put(self, ss, es, output_id, data):
        self.records.append((ss, es, output_id, data))


def _install_stub():
    if 'sigrokdecode' in sys.modules:
        return
    mod = types.ModuleType('sigrokdecode')
    mod.Decoder = _StubDecoder
    mod.OUTPUT_ANN = 0
    mod.OUTPUT_PYTHON = 1
    mod.OUTPUT_BINARY = 2
    mod.OUTPUT_META = 3
    sys.modules['sigrokdecode'] = mod


_install_stub()


# --- packet construction ----------------------------------------------------

def bitstring(word, nbits):
    '''MSB-first '1'/'0' string, the way the jtag decoder renders a scan.'''
    return ''.join('1' if (word >> i) & 1 else '0'
                   for i in reversed(range(nbits)))


class Harness:
    '''Feeds synthetic jtag OUTPUT_PYTHON packets into the decoder.'''

    DT = 10             # samples per shifted bit
    GAP = 5             # idle samples between scans

    def __init__(self, **options):
        from riscv_dmi.pd import Decoder

        self.cls = Decoder
        self.dec = Decoder()
        opts = {o['id']: o['default'] for o in Decoder.options}
        opts.update(options)
        self.dec.options = opts
        self.dec.start()
        self.t = 0

    # One scan: bit i (LSB-numbered, earliest in time) covers
    # [t0 + i*DT, t0 + (i+1)*DT]; the packet lists bits MSB-first.
    def _packet(self, word, nbits, t0):
        sn = [[t0 + b * self.DT, t0 + (b + 1) * self.DT]
              for b in reversed(range(nbits))]
        return [bitstring(word, nbits), sn]

    def scan(self, kind, tdi, tdo, nbits):
        '''Emit '<kind> TDI' then '<kind> TDO' for one scan, as jtag does.'''
        t0 = self.t
        ss, es = t0, t0 + nbits * self.DT
        self.dec.decode(ss, es, ['NEW STATE', 'UPDATE-' + kind])
        self.dec.decode(ss, es, [kind + ' TDI', self._packet(tdi, nbits, t0)])
        self.dec.decode(ss, es, [kind + ' TDO', self._packet(tdo, nbits, t0)])
        self.t = es + self.GAP
        return ss, es

    def ir(self, value, nbits=5):
        return self.scan('IR', value, 0x01, nbits)

    def dr(self, tdi, tdo, nbits):
        return self.scan('DR', tdi, tdo, nbits)

    # --- result access -----------------------------------------------------

    def anns(self, cls=None):
        '''Annotation records as (ss, es, class, texts).'''
        out = [(ss, es, d[0], d[1]) for ss, es, oid, d in self.dec.records
               if oid == 0]
        return [a for a in out if cls is None or a[2] == cls]

    def texts(self, cls):
        return [a[3][0] for a in self.anns(cls)]

    def python(self, ptype=None):
        out = [d for _, _, oid, d in self.dec.records if oid == 1]
        return [d for d in out if ptype is None or d[0] == ptype]


@pytest.fixture
def harness():
    return Harness


# --- DR word builders -------------------------------------------------------

def dtmcs_word(version=1, abits=7, dmistat=0, idle=5):
    return version | (abits << 4) | (dmistat << 10) | (idle << 12)


def dtmcs_write_word(dmireset=False, dmihardreset=False):
    return (int(bool(dmireset)) << 16) | (int(bool(dmihardreset)) << 17)


def dmi_req_word(op, address=0, data=0):
    return (address << 34) | ((data & 0xffffffff) << 2) | (op & 3)


def dmi_res_word(status=0, data=0):
    return ((data & 0xffffffff) << 2) | (status & 3)


def dmi_bits(abits=7):
    return abits + 34
