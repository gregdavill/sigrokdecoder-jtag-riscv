# This file is part of the sigrokdecode-jtag-riscv project.
# SPDX-License-Identifier: BSD-3-Clause

'''RISC-V External Debug DMI decoder, stacked on the 'jtag' decoder.

In the RISC-V JTAG DTM/DMI a single DR scan submits an operation and a
result of the *previous* operation. Two directions are decoded
independently onto separate annotation rows.
'''

import sigrokdecode as srd

from . import disasm, dm_fields
from .dm_regs import (
    DMI_OP_IN, DMI_OP_OUT, DMI_OP_NOP, DMI_OP_READ, DMI_OP_WRITE,
    DMI_STATUS_BUSY, DMI_STATUS_FAILED, DMI_STATUS_SUCCESS,
    IR_MAP, dm_reg_name, progbuf_index,
)

# Annotation classes (keep in sync with Decoder.annotations below).
(A_IR, A_DTMCS_W, A_DTMCS, A_REQ, A_RES, A_XACT, A_ASM, A_REQ_FIELD,
 A_RES_FIELD, A_WARN) = range(10)

# dmi DR layout: op[1:0], data[33:2], address[abits+33:34].
DMI_OP_LO, DMI_OP_HI = 0, 1
DMI_DATA_LO, DMI_DATA_HI = 2, 33
DMI_ADDR_LO = 34
DMI_OVERHEAD_BITS = 34          # DR width == abits + 34
DEFAULT_ABITS = 7               # last-resort guess, see effective_abits()


def bitfield(word, lo, hi):
    '''Extract bit field [hi:lo] as an int.'''
    if hi < lo:
        return 0
    return (word >> lo) & ((1 << (hi - lo + 1)) - 1)


class Decoder(srd.Decoder):
    api_version = 3
    id = 'jtag_riscv'
    name = 'JTAG / RISC-V'
    longname = 'Joint Test Action Group / RISC-V External Debug'
    desc = 'RISC-V Debug Transport Module: dtmcs + Debug Module Interface.'
    license = 'bsd-3'
    inputs = ['jtag']
    outputs = ['jtag_riscv']
    tags = ['Debug/trace']
    options = (
        {'id': 'abits', 'desc': 'DMI address bits (0 = auto from dtmcs)',
         'default': 0},
        {'id': 'assoc', 'desc': 'Associate read result with request',
         'default': 'yes', 'values': ('yes', 'no')},
        {'id': 'fields', 'desc': 'Decode Debug Module register fields',
         'default': 'yes', 'values': ('yes', 'no')},
        {'id': 'disasm', 'desc': 'Disassemble program buffer words',
         'default': 'yes', 'values': ('yes', 'no')},
        {'id': 'xlen', 'desc': 'XLEN for program buffer disassembly',
         'default': 32, 'values': (32, 64)},
    )
    annotations = (
        ('ir', 'Instruction'),
        ('dtmcs-write', 'DTM control write'),
        ('dtmcs', 'DTM control'),
        ('req', 'DMI request'),
        ('res', 'DMI result'),
        ('xact', 'DMI transaction'),
        ('asm', 'Program buffer'),
        ('req-field', 'Request field'),
        ('res-field', 'Result field'),
        ('warning', 'Warning'),
    )
    # TDI (request) and TDO (result) share the same span,
    # so split their annotation row.
    annotation_rows = (
        ('instructions', 'Instructions', (A_IR,)),
        ('requests', 'DMI requests', (A_REQ, A_DTMCS_W)),
        ('results', 'DMI results', (A_RES, A_DTMCS)),
        ('transactions', 'DMI transactions', (A_XACT,)),
        ('progbuf', 'Program buffer', (A_ASM,)),
        ('req-fields', 'Request fields', (A_REQ_FIELD,)),
        ('res-fields', 'Result fields', (A_RES_FIELD,)),
        ('warnings', 'Warnings', (A_WARN,)),
    )

    def __init__(self):
        self.reset()

    def reset(self):
        self.ss = self.es = 0
        self.ir = 'unknown'          # currently selected DTM register
        self.abits = 0               # effective dmi address-bit count
        self.abits_warned = False
        self.assoc = True
        self.fields = True
        self.do_disasm = True
        self.xlen = 32
        self.disasm_warned = False
        # Pipeline state: 'pending' is the request submitted by the most
        # recent DR scan; 'awaiting' is the one whose result is arriving on
        # the TDO of the scan being decoded right now.
        self.pending = None
        self.awaiting = None
        # Sticky DMI error ('busy'/'failed'); cleared by dtmcs.dmireset.
        self.sticky = None

    def start(self):
        self.out_ann = self.register(srd.OUTPUT_ANN)
        self.out_py = self.register(srd.OUTPUT_PYTHON)
        self.abits = int(self.options['abits'])
        self.assoc = self.options['assoc'] == 'yes'
        self.fields = self.options['fields'] == 'yes'
        self.do_disasm = self.options['disasm'] == 'yes'
        self.xlen = int(self.options['xlen'])

    # --- helpers -----------------------------------------------------------

    def putx(self, ss, es, ann, texts):
        self.put(ss, es, self.out_ann, [ann, texts])

    def putp(self, ptype, pdata):
        self.put(self.ss, self.es, self.out_py, [ptype, pdata])

    def span(self, samplenums, lo, hi):
        '''Sample span [ss, es] covering LSB-numbered bits [lo..hi].'''
        n = len(samplenums)
        if n == 0:
            return self.ss, self.es
        lo = max(0, min(lo, n - 1))
        hi = max(0, min(hi, n - 1))
        ss = samplenums[lo][0]
        es = samplenums[hi][1]
        if es is None or es < 0:
            es = self.es
        return ss, es

    def putf(self, samplenums, lo, hi, ann, texts):
        ss, es = self.span(samplenums, lo, hi)
        self.putx(ss, es, ann, texts)

    def put_data_fields(self, samplenums, data, ann, address=None):
        '''Annotate the 32-bit payload, split into register fields if known.'''
        fields = dm_fields.decode(address, data) if self.fields else []
        if not fields:
            self.putf(samplenums, DMI_DATA_LO, DMI_DATA_HI, ann,
                      ['data=0x%08x' % data, 'data'])
            return
        for lo, hi, text in fields:
            self.putf(samplenums, DMI_DATA_LO + lo, DMI_DATA_LO + hi, ann,
                      [text, text.split('=')[0]])

    def with_fields(self, text, address, data):
        '''Annotation texts for `text`, longest first with a field summary.'''
        summary = dm_fields.summarise(address, data) if self.fields else None
        if summary is None:
            return [text]
        return ['%s (%s)' % (text, summary), text]

    def progbuf_text(self, word):
        '''Hex + disassembly for a program buffer word.'''
        if not self.do_disasm:
            return '0x%08x' % word
        if not disasm.available(self.xlen) and not self.disasm_warned:
            self.putx(self.ss, self.es, A_WARN,
                      ['program buffer disassembly unavailable (%s)'
                       % disasm.unavailable_reason(), 'no capstone'])
            self.disasm_warned = True
        return disasm.format_word(word, self.xlen)

    # --- dtmcs -------------------------------------------------------------

    def decode_dtmcs_write(self, word, samplenums):
        '''TDI side of a dtmcs scan: the two write-1 reset strobes.'''
        dmireset = bitfield(word, 16, 16)
        dmihardreset = bitfield(word, 17, 17)
        if not (dmireset or dmihardreset):
            return

        strobes = []
        if dmireset:
            strobes.append('dmireset')
            self.putf(samplenums, 16, 16, A_REQ_FIELD, ['dmireset', 'rst'])
        if dmihardreset:
            strobes.append('dmihardreset')
            self.putf(samplenums, 17, 17, A_REQ_FIELD, ['dmihardreset', 'hrst'])

        text = ' + '.join(strobes)
        self.putx(self.ss, self.es, A_DTMCS_W, ['dtmcs: %s' % text, text])
        self.putp('DTMCS WRITE', {'dmireset': bool(dmireset),
                                  'dmihardreset': bool(dmihardreset)})

        # Either strobe clears the sticky error state, which is the whole
        # reason the debugger issued it.
        if self.sticky is not None:
            self.putx(self.ss, self.es, A_XACT,
                      ['DMI %s cleared by %s' % (self.sticky, text), 'cleared'])
            self.sticky = None

    def decode_dtmcs(self, word, samplenums):
        '''TDO side of a dtmcs scan: the DTM status itself.'''
        version = bitfield(word, 0, 3)
        abits = bitfield(word, 4, 9)
        dmistat = bitfield(word, 10, 11)
        idle = bitfield(word, 12, 14)

        # Learn abits unless pinned via option.
        if int(self.options['abits']) == 0 and abits:
            self.abits = abits

        self.putx(self.ss, self.es, A_DTMCS,
                  ['dtmcs: version=%d abits=%d dmistat=%s idle=%d'
                   % (version, abits, DMI_OP_OUT.get(dmistat, '?'), idle),
                   'dtmcs abits=%d' % abits])
        self.putf(samplenums, 0, 3, A_RES_FIELD, ['version=%d' % version, 'ver'])
        self.putf(samplenums, 4, 9, A_RES_FIELD, ['abits=%d' % abits, 'abits'])
        self.putf(samplenums, 10, 11, A_RES_FIELD,
                  ['dmistat=%s' % DMI_OP_OUT.get(dmistat, '?'), 'stat'])
        self.putf(samplenums, 12, 14, A_RES_FIELD, ['idle=%d' % idle, 'idle'])
        self.putp('DTMCS', {'version': version, 'abits': abits,
                            'dmistat': dmistat, 'idle': idle})

        if version != 1:
            self.putx(self.ss, self.es, A_WARN,
                      ['unexpected DTM version %d (expected 1)' % version,
                       'version %d' % version])
        if dmistat in (DMI_STATUS_FAILED, DMI_STATUS_BUSY):
            name = DMI_OP_OUT[dmistat]
            self.putx(self.ss, self.es, A_WARN, ['dmistat=%s' % name, name])
            self.sticky = name

    # --- dmi ---------------------------------------------------------------

    def effective_abits(self, total_bits):
        '''Resolve abits, falling back to the observed DR width.'''
        if self.abits:
            return self.abits

        # dmi width == abits + 34, so the scan length gives it away.
        guess = max(total_bits - DMI_OVERHEAD_BITS, 0) or DEFAULT_ABITS
        if not self.abits_warned:
            self.putx(self.ss, self.es, A_WARN,
                      ['abits unknown; assuming %d (set the abits option or '
                       'capture a dtmcs read)' % guess, 'abits?'])
            self.abits_warned = True
        self.abits = guess
        return guess

    def decode_dmi_request(self, word, samplenums, total_bits):
        '''TDI side of a dmi scan: the operation being submitted.'''
        abits = self.effective_abits(total_bits)
        op = bitfield(word, DMI_OP_LO, DMI_OP_HI)
        data = bitfield(word, DMI_DATA_LO, DMI_DATA_HI)
        address = bitfield(word, DMI_ADDR_LO, DMI_ADDR_LO + abits - 1)
        reg = dm_reg_name(address)
        opname = DMI_OP_IN.get(op, 'reserved')

        # The jtag decoder emits TDI before TDO for the same scan, so the
        # request from the previous scan becomes the one awaiting its result.
        self.awaiting = self.pending
        self.pending = {
            'op': op, 'opname': opname, 'address': address, 'reg': reg,
            'data': data, 'ss': self.ss, 'es': self.es,
            # A sticky DMI error means the DTM ignores this access entirely.
            'ignored': self.sticky is not None,
        }

        if op == DMI_OP_WRITE:
            text = '%s <= 0x%08x' % (reg, data)
        elif op == DMI_OP_READ:
            text = '%s ?' % reg
        else:
            text = opname.upper()
        self.putx(self.ss, self.es, A_REQ,
                  self.with_fields(text, address if op == DMI_OP_WRITE else None,
                                   data) + [reg if op else opname])

        self.putf(samplenums, DMI_OP_LO, DMI_OP_HI, A_REQ_FIELD,
                  ['op=%s' % opname, 'op'])
        # Only a write carries a meaningful payload on the way in.
        self.put_data_fields(samplenums, data, A_REQ_FIELD,
                             address if op == DMI_OP_WRITE else None)
        self.putf(samplenums, DMI_ADDR_LO, DMI_ADDR_LO + abits - 1, A_REQ_FIELD,
                  ['addr=0x%x (%s)' % (address, reg), 'addr'])
        self.putp('DMI REQUEST', {'op': op, 'opname': opname,
                                  'address': address, 'reg': reg,
                                  'data': data})

        # Words written to the program buffer are RISC-V instructions.
        if op == DMI_OP_WRITE and progbuf_index(address) is not None:
            asm = self.progbuf_text(data)
            self.putx(self.ss, self.es, A_ASM, ['%s <= %s' % (reg, asm), asm])

    def decode_dmi_result(self, word, samplenums, total_bits):
        '''TDO side of a dmi scan: the result of the *previous* operation.'''
        status = bitfield(word, DMI_OP_LO, DMI_OP_HI)
        data = bitfield(word, DMI_DATA_LO, DMI_DATA_HI)
        stname = DMI_OP_OUT.get(status, 'reserved')

        req, self.awaiting = self.awaiting, None

        self.putx(self.ss, self.es, A_RES,
                  ['%s data=0x%08x' % (stname, data), stname])
        self.putf(samplenums, DMI_OP_LO, DMI_OP_HI, A_RES_FIELD,
                  ['status=%s' % stname, 'st'])
        # Which register this data came from is only known once the result is
        # paired with the read that asked for it.
        read = (self.assoc and req is not None and req['op'] == DMI_OP_READ
                and status == DMI_STATUS_SUCCESS)
        self.put_data_fields(samplenums, data, A_RES_FIELD,
                             req['address'] if read else None)
        self.putp('DMI RESULT', {'status': status, 'statusname': stname,
                                 'data': data})

        if status in (DMI_STATUS_FAILED, DMI_STATUS_BUSY):
            # Sticky: warn on the transition only, or every scan until the
            # debugger issues dmireset would carry an identical warning.
            if self.sticky != stname:
                self.putx(self.ss, self.es, A_WARN,
                          ['DMI %s - accesses ignored until dtmcs.dmireset'
                           % stname, 'DMI %s' % stname])
            self.sticky = stname
            # The DTM also drops the operation submitted by this very scan.
            if self.pending is not None:
                self.pending['ignored'] = True

        if self.assoc:
            self.associate(req, status, stname, data)

    def associate(self, req, status, stname, data):
        '''Pair this result with the request that produced it.'''
        if req is None or req['op'] == DMI_OP_NOP:
            return

        if req['ignored']:
            self.putx(self.ss, self.es, A_XACT,
                      ['%s %s ignored (DTM %s)'
                       % (req['opname'], req['reg'], self.sticky or 'error'),
                       'ignored'])
            return

        if status != DMI_STATUS_SUCCESS:
            self.putx(self.ss, self.es, A_XACT,
                      ['%s %s: %s' % (req['opname'], req['reg'], stname),
                       stname])
            return

        if req['op'] == DMI_OP_READ:
            value = data
            if progbuf_index(req['address']) is not None:
                text = '%s => %s' % (req['reg'], self.progbuf_text(data))
            else:
                text = '%s => 0x%08x' % (req['reg'], data)
        else:
            value = req['data']
            text = '%s <= 0x%08x ok' % (req['reg'], value)
        self.putx(self.ss, self.es, A_XACT,
                  self.with_fields(text, req['address'], value) + [req['reg']])
        self.putp('DMI TRANSACTION',
                  {'op': req['op'], 'opname': req['opname'],
                   'address': req['address'], 'reg': req['reg'],
                   'data': data if req['op'] == DMI_OP_READ else req['data'],
                   'status': status, 'req_ss': req['ss'], 'req_es': req['es']})

    # --- OUTPUT_PYTHON entry point ----------------------------------------

    def decode(self, ss, es, data):
        cmd, val = data
        self.ss, self.es = ss, es

        if cmd == 'NEW STATE':
            return

        # val := (MSB-first '1'/'0' string, per-bit [ss, es] list).
        bitstring, samplenums = val
        if not bitstring:
            return
        samplenums = list(samplenums)
        samplenums.reverse()             # samplenums[i] -> bit i (LSB = 0)
        word = int(bitstring, 2)
        nbits = len(bitstring)

        if cmd == 'IR TDI':
            self.ir = IR_MAP.get(word, 'unknown')
            self.putx(self.ss, self.es, A_IR,
                      ['IR: %s (0x%x)' % (self.ir, word), self.ir])
            self.putp('IR', self.ir)
        elif cmd == 'DR TDI':
            if self.ir == 'dtmcs':
                self.decode_dtmcs_write(word, samplenums)
            elif self.ir == 'dmi':
                self.decode_dmi_request(word, samplenums, nbits)
        elif cmd == 'DR TDO':
            if self.ir == 'dtmcs':
                self.decode_dtmcs(word, samplenums)
            elif self.ir == 'dmi':
                self.decode_dmi_result(word, samplenums, nbits)
            elif self.ir == 'idcode':
                self.putx(self.ss, self.es, A_RES,
                          ['IDCODE: 0x%08x' % word, '0x%08x' % word])
                self.putp('IDCODE', word)
