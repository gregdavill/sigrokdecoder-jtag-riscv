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
(A_REQ, A_DTMCS_W, A_IR, A_XACT, A_DTMCS, A_IDCODE, A_ERR) = range(7)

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
        ('req', 'DMI request'),
        ('dtmcs-write', 'DTM control write'),
        ('ir', 'Instruction'),
        ('xact', 'DMI transaction'),
        ('dtmcs', 'DTM control'),
        ('idcode', 'IDCODE'),
        ('error', 'Error'),
    )
    # TDI (request) and TDO (result) share the same span,
    # so split their annotation row.
    annotation_rows = (
        ('requests', 'DMI requests', (A_REQ, A_DTMCS_W, A_IR)),
        ('transactions', 'DMI transactions', (A_XACT, A_DTMCS, A_IDCODE)),
        ('errors', 'DMI errors', (A_ERR,)),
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
        # Errors seen in the scan being decoded, flushed as one annotation.
        self.errors = []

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

    def error(self, text, short):
        '''Queue an error for this scan (see flush_errors).'''
        self.errors.append((text, short))

    def flush_errors(self):
        '''Emit the scan's errors as one annotation.

        A scan's TDI and TDO packets cover identical samples and either can
        raise, so they are merged rather than put separately - two error
        annotations over the same span would overlap on the row.
        '''
        if not self.errors:
            return
        if len(self.errors) == 1:
            texts = list(self.errors[0])
        else:
            texts = ['; '.join(e[0] for e in self.errors),
                     '; '.join(e[1] for e in self.errors)]
        self.putx(self.ss, self.es, A_ERR, texts)
        self.errors = []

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
            self.error('program buffer disassembly unavailable (%s)'
                       % disasm.unavailable_reason(), 'no capstone')
            self.disasm_warned = True
        return disasm.format_word(word, self.xlen)

    # --- dtmcs -------------------------------------------------------------

    def decode_dtmcs_write(self, word):
        '''TDI side of a dtmcs scan: the two write-1 reset strobes.'''
        dmireset = bitfield(word, 16, 16)
        dmihardreset = bitfield(word, 17, 17)
        if not (dmireset or dmihardreset):
            return

        strobes = []
        if dmireset:
            strobes.append('dmireset')
        if dmihardreset:
            strobes.append('dmihardreset')
        text = ' + '.join(strobes)

        # Either strobe clears the sticky error state, which is the whole
        # reason the debugger issued it - so say what it cleared, here on the
        # request that did it rather than as an annotation of its own.
        if self.sticky is not None:
            long_text = 'dtmcs: %s (clears DMI %s)' % (text, self.sticky)
            self.sticky = None
        else:
            long_text = 'dtmcs: %s' % text

        self.putx(self.ss, self.es, A_DTMCS_W, [long_text, text])
        self.putp('DTMCS WRITE', {'dmireset': bool(dmireset),
                                  'dmihardreset': bool(dmihardreset)})

    def decode_dtmcs(self, word):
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
        self.putp('DTMCS', {'version': version, 'abits': abits,
                            'dmistat': dmistat, 'idle': idle})

        if version != 1:
            self.error('unexpected DTM version %d (expected 1)' % version,
                       'version %d' % version)
        if dmistat in (DMI_STATUS_FAILED, DMI_STATUS_BUSY):
            name = DMI_OP_OUT[dmistat]
            self.error('dmistat=%s' % name, name)
            self.sticky = name

    # --- dmi ---------------------------------------------------------------

    def effective_abits(self, total_bits):
        '''Resolve abits, falling back to the observed DR width.'''
        if self.abits:
            return self.abits

        # dmi width == abits + 34, so the scan length gives it away.
        guess = max(total_bits - DMI_OVERHEAD_BITS, 0) or DEFAULT_ABITS
        if not self.abits_warned:
            self.error('abits unknown; assuming %d (set the abits option or '
                       'capture a dtmcs read)' % guess, 'abits?')
            self.abits_warned = True
        self.abits = guess
        return guess

    def decode_dmi_request(self, word, total_bits):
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
            # Words written to the program buffer are RISC-V instructions,
            # so they are disassembled in place rather than on a row of their
            # own - the address already says it is a progbuf slot.
            if progbuf_index(address) is not None:
                text = '%s <= %s' % (reg, self.progbuf_text(data))
            else:
                text = '%s <= 0x%08x' % (reg, data)
        elif op == DMI_OP_READ:
            text = '%s ?' % reg
        else:
            text = opname.upper()
        self.putx(self.ss, self.es, A_REQ,
                  self.with_fields(text, address if op == DMI_OP_WRITE else None,
                                   data) + [reg if op else opname])
        self.putp('DMI REQUEST', {'op': op, 'opname': opname,
                                  'address': address, 'reg': reg,
                                  'data': data})

    def decode_dmi_result(self, word):
        '''TDO side of a dmi scan: the result of the *previous* operation.'''
        status = bitfield(word, DMI_OP_LO, DMI_OP_HI)
        data = bitfield(word, DMI_DATA_LO, DMI_DATA_HI)
        stname = DMI_OP_OUT.get(status, 'reserved')

        req, self.awaiting = self.awaiting, None

        self.putp('DMI RESULT', {'status': status, 'statusname': stname,
                                 'data': data})

        if status in (DMI_STATUS_FAILED, DMI_STATUS_BUSY):
            # Sticky: report the transition only, or every scan until the
            # debugger issues dmireset would carry an identical error.
            if self.sticky != stname:
                self.error('DMI %s - accesses ignored until dtmcs.dmireset'
                           % stname, 'DMI %s' % stname)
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
        # 'NEW STATE' arrives once per TCK edge and outnumbers the scan
        # packets by more than 20:1, so it is rejected before anything else
        # is unpacked - this branch is by far the hottest path here.
        cmd = data[0]
        if cmd == 'NEW STATE':
            return

        # data[1] := (MSB-first '1'/'0' string, per-bit [ss, es] list). Only
        # the bits are needed; every annotation spans the whole scan, so the
        # per-bit sample numbers are left untouched.
        bitstring = data[1][0]
        if not bitstring:
            return
        self.ss, self.es = ss, es
        word = int(bitstring, 2)

        if cmd == 'DR TDI':
            if self.ir == 'dmi':
                self.decode_dmi_request(word, len(bitstring))
            elif self.ir == 'dtmcs':
                self.decode_dtmcs_write(word)
        elif cmd == 'DR TDO':
            if self.ir == 'dmi':
                self.decode_dmi_result(word)
            elif self.ir == 'dtmcs':
                self.decode_dtmcs(word)
            elif self.ir == 'idcode':
                self.putx(self.ss, self.es, A_IDCODE,
                          ['IDCODE: 0x%08x' % word, '0x%08x' % word])
                self.putp('IDCODE', word)
            # Both halves of the scan have been seen, so any error raised by
            # either can now be emitted as a single annotation.
            self.flush_errors()
        elif cmd == 'IR TDI':
            self.ir = IR_MAP.get(word, 'unknown')
            self.putx(self.ss, self.es, A_IR,
                      ['IR: %s (0x%x)' % (self.ir, word), self.ir])
            self.putp('IR', self.ir)
