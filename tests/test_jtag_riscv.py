# This file is part of the sigrokdecode-jtag-riscv project.
# SPDX-License-Identifier: BSD-3-Clause

'''Decoder tests driven by synthetic jtag OUTPUT_PYTHON packets.'''

import pytest

from conftest import (
    Harness, dmi_bits, dmi_req_word, dmi_res_word, dtmcs_word,
    dtmcs_write_word,
)
from jtag_riscv import disasm, dm_fields
from jtag_riscv.pd import (
    A_DTMCS, A_DTMCS_W, A_ERR, A_IDCODE, A_IR, A_REQ, A_XACT, Decoder,
    bitfield,
)

IR_IDCODE, IR_DTMCS, IR_DMI, IR_BYPASS = 0x01, 0x10, 0x11, 0x1f
DMCONTROL, DMSTATUS, PROGBUF0, PROGBUF1 = 0x10, 0x11, 0x20, 0x21

EBREAK = 0x00100073
TWO_CLI = 0x45814501        # c.li a0, 0 ; c.li a1, 0


@pytest.fixture(autouse=True)
def _clear_caches():
    '''Memoisation is module-level, so tests must not inherit each other's.'''
    disasm._RENDERED.clear()
    dm_fields._SUMMARIES.clear()
    yield


# --- tables -----------------------------------------------------------------

def test_annotation_tables_are_consistent():
    '''Every annotation class belongs to exactly one row.'''
    seen = []
    for _name, _label, classes in Decoder.annotation_rows:
        for c in classes:
            assert 0 <= c < len(Decoder.annotations)
            seen.append(c)
    assert sorted(seen) == list(range(len(Decoder.annotations)))


def test_there_are_three_rows():
    '''Requests, transactions and errors carry the whole protocol.'''
    assert [r[0] for r in Decoder.annotation_rows] == \
        ['requests', 'transactions', 'errors']


def test_bitfield():
    assert bitfield(0b1101, 0, 1) == 0b01
    assert bitfield(0b1101, 2, 3) == 0b11
    assert bitfield(0xdeadbeef, 0, 31) == 0xdeadbeef
    assert bitfield(0xff, 4, 3) == 0       # empty (hi < lo) field


# --- IR ---------------------------------------------------------------------

def test_ir_tracking(harness):
    h = harness()
    for ir, name in ((IR_DTMCS, 'dtmcs'), (IR_DMI, 'dmi'),
                     (IR_IDCODE, 'idcode'), (IR_BYPASS, 'bypass'), (0x07, 'unknown')):
        h.ir(ir)
        assert h.dec.ir == name
    assert h.texts(A_IR)[0] == 'IR: dtmcs (0x10)'
    assert h.texts(A_IR)[-1] == 'IR: unknown (0x7)'
    assert [p[1] for p in h.python('IR')] == \
        ['dtmcs', 'dmi', 'idcode', 'bypass', 'unknown']


def test_idcode_read(harness):
    h = harness()
    h.ir(IR_IDCODE)
    h.dr(0, 0x20000913, 32)
    assert h.texts(A_IDCODE) == ['IDCODE: 0x20000913']
    assert h.python('IDCODE') == [['IDCODE', 0x20000913]]


# --- dtmcs ------------------------------------------------------------------

def test_dtmcs_read_decodes_fields_and_learns_abits(harness):
    h = harness()
    h.ir(IR_DTMCS)
    h.dr(0, dtmcs_word(version=1, abits=6, dmistat=0, idle=5), 32)

    assert h.dec.abits == 6
    assert h.texts(A_DTMCS) == \
        ['dtmcs: version=1 abits=6 dmistat=success idle=5']
    assert h.texts(A_ERR) == []
    assert h.python('DTMCS')[0][1] == \
        {'version': 1, 'abits': 6, 'dmistat': 0, 'idle': 5}


def test_dtmcs_unexpected_version_warns(harness):
    h = harness()
    h.ir(IR_DTMCS)
    h.dr(0, dtmcs_word(version=0), 32)
    assert h.texts(A_ERR) == ['unexpected DTM version 0 (expected 1)']


def test_dtmcs_write_strobes(harness):
    h = harness()
    h.ir(IR_DTMCS)
    h.dr(dtmcs_write_word(dmireset=True), dtmcs_word(), 32)
    assert h.texts(A_DTMCS_W) == ['dtmcs: dmireset']

    h.dr(dtmcs_write_word(dmireset=True, dmihardreset=True), dtmcs_word(), 32)
    assert h.texts(A_DTMCS_W)[-1] == 'dtmcs: dmireset + dmihardreset'

    # A plain dtmcs read carries no strobes and gets no request annotation.
    h.dr(0, dtmcs_word(), 32)
    assert len(h.texts(A_DTMCS_W)) == 2


# --- dmi requests -----------------------------------------------------------

def test_dmi_write_request(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    h.dr(dmi_req_word(2, DMCONTROL, 0x80000001), 0, dmi_bits(7))

    assert h.texts(A_REQ) == ['dmcontrol <= 0x80000001 (haltreq, dmactive)']
    assert h.python('DMI REQUEST')[0][1] == {
        'op': 2, 'opname': 'write', 'address': DMCONTROL,
        'reg': 'dmcontrol', 'data': 0x80000001,
    }


def test_request_spans_the_whole_scan(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    ss, es = h.dr(dmi_req_word(2, DMCONTROL, 0x80000001), 0, dmi_bits(7))
    assert h.anns(A_REQ)[0][:2] == (ss, es)


def test_payload_stays_plain_when_the_register_is_unknown(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    h.dr(dmi_req_word(2, 0x7e, 0x80000001), 0, dmi_bits(7))
    assert h.texts(A_REQ) == ['reg@0x7e <= 0x80000001']


def test_dmi_read_and_nop_requests(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    n = dmi_bits(7)
    h.dr(dmi_req_word(1, DMSTATUS), 0, n)
    h.dr(dmi_req_word(0), 0, n)
    assert h.texts(A_REQ) == ['dmstatus ?', 'NOP']


def test_unknown_register_address(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    h.dr(dmi_req_word(1, 0x7e), 0, dmi_bits(7))
    assert h.texts(A_REQ) == ['reg@0x7e ?']


# --- abits resolution -------------------------------------------------------

def test_abits_option_overrides_dtmcs(harness):
    h = harness(abits=5)
    h.ir(IR_DTMCS)
    h.dr(0, dtmcs_word(abits=7), 32)
    assert h.dec.abits == 5


def test_abits_guessed_from_scan_width(harness):
    h = harness()                       # no option, no dtmcs read
    h.ir(IR_DMI)
    h.dr(dmi_req_word(2, DMCONTROL, 0xdeadbeef), 0, dmi_bits(6))

    assert h.dec.abits == 6             # recovered from the 40-bit DR
    assert h.texts(A_REQ)[0].startswith('dmcontrol <= 0xdeadbeef')
    warnings = [t for t in h.texts(A_ERR) if 'abits unknown' in t]
    assert len(warnings) == 1

    # The warning is emitted once, not on every scan.
    h.dr(dmi_req_word(2, DMCONTROL, 0), 0, dmi_bits(6))
    assert len([t for t in h.texts(A_ERR) if 'abits unknown' in t]) == 1


# --- pipeline association ---------------------------------------------------

def test_read_result_is_paired_with_its_request(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    n = dmi_bits(7)
    # Scan A submits the read; scan B (a nop) collects its result.
    h.dr(dmi_req_word(1, DMSTATUS), dmi_res_word(0, 0), n)
    _ss, es = h.dr(dmi_req_word(0), dmi_res_word(0, 0x00000482), n)

    assert h.texts(A_XACT) == \
        ['dmstatus => 0x00000482 (anyrunning, authenticated, version=0.13)']
    # The transaction is annotated where the data actually appeared.
    assert h.anns(A_XACT)[0][1] == es
    assert h.python('DMI TRANSACTION')[0][1]['reg'] == 'dmstatus'
    assert h.python('DMI TRANSACTION')[0][1]['data'] == 0x482


def test_write_result_is_paired_with_its_request(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    n = dmi_bits(7)
    h.dr(dmi_req_word(2, DMCONTROL, 0x80000001), dmi_res_word(0), n)
    h.dr(dmi_req_word(0), dmi_res_word(0), n)
    assert h.texts(A_XACT) == ['dmcontrol <= 0x80000001 ok (haltreq, dmactive)']


def test_nop_requests_produce_no_transaction(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    n = dmi_bits(7)
    h.dr(dmi_req_word(0), dmi_res_word(0), n)
    h.dr(dmi_req_word(0), dmi_res_word(0), n)
    assert h.texts(A_XACT) == []


def test_assoc_option_disables_pairing(harness):
    '''Without pairing the transaction row is empty - requests still show.'''
    h = harness(abits=7, assoc='no')
    h.ir(IR_DMI)
    n = dmi_bits(7)
    h.dr(dmi_req_word(1, DMSTATUS), dmi_res_word(0), n)
    h.dr(dmi_req_word(0), dmi_res_word(0, 0x482), n)

    assert h.texts(A_XACT) == []
    assert h.texts(A_REQ) == ['dmstatus ?', 'NOP']
    # The result is still reported to any stacked decoder.
    assert h.python('DMI RESULT')[-1][1]['data'] == 0x482


def test_results_reach_output_python_regardless_of_pairing(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    h.dr(dmi_req_word(0), dmi_res_word(0, 0x1234), dmi_bits(7))
    assert h.python('DMI RESULT')[0][1] == \
        {'status': 0, 'statusname': 'success', 'data': 0x1234}


# --- sticky error handling --------------------------------------------------

def test_busy_is_sticky_until_dmireset(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    n = dmi_bits(7)

    h.dr(dmi_req_word(1, DMSTATUS), dmi_res_word(0), n)          # scan A
    h.dr(dmi_req_word(1, DMSTATUS), dmi_res_word(3), n)          # A -> busy
    h.dr(dmi_req_word(0), dmi_res_word(3), n)                    # B ignored

    assert h.texts(A_XACT) == ['read dmstatus: busy',
                               'read dmstatus ignored (DTM busy)']
    # Report the transition into the sticky state, not every scan.
    assert len([t for t in h.texts(A_ERR) if 'busy' in t]) == 1
    assert h.dec.sticky == 'busy'

    # dmireset clears it, and the request that did so says what it cleared.
    h.ir(IR_DTMCS)
    h.dr(dtmcs_write_word(dmireset=True), dtmcs_word(), 32)
    assert h.dec.sticky is None
    assert h.texts(A_DTMCS_W)[-1] == 'dtmcs: dmireset (clears DMI busy)'

    h.ir(IR_DMI)
    h.dr(dmi_req_word(1, DMSTATUS), dmi_res_word(0), n)
    h.dr(dmi_req_word(0), dmi_res_word(0, 0x482), n)
    assert h.texts(A_XACT)[-1] == \
        'dmstatus => 0x00000482 (anyrunning, authenticated, version=0.13)'


def test_failed_status_warns_and_marks_transaction(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    n = dmi_bits(7)
    h.dr(dmi_req_word(2, DMCONTROL, 1), dmi_res_word(0), n)
    h.dr(dmi_req_word(0), dmi_res_word(2), n)

    assert h.texts(A_XACT) == ['write dmcontrol: failed']
    assert any('failed' in t for t in h.texts(A_ERR))


def test_dmistat_in_dtmcs_sets_sticky(harness):
    h = harness()
    h.ir(IR_DTMCS)
    h.dr(0, dtmcs_word(dmistat=3), 32)
    assert h.dec.sticky == 'busy'
    assert h.texts(A_ERR) == ['dmistat=busy']


def test_errors_in_one_scan_are_merged(harness):
    '''TDI and TDO cover the same samples, so their errors must not stack.'''
    h = harness()
    h.ir(IR_DTMCS)
    h.dr(0, dtmcs_word(version=0, dmistat=3), 32)

    assert h.texts(A_ERR) == \
        ['unexpected DTM version 0 (expected 1); dmistat=busy']


# --- program buffer disassembly --------------------------------------------

def test_progbuf_write_is_disassembled_in_place(harness):
    '''Disassembly rides on the request; there is no separate progbuf row.'''
    pytest.importorskip('capstone')
    h = harness(abits=7)
    h.ir(IR_DMI)
    n = dmi_bits(7)
    h.dr(dmi_req_word(2, PROGBUF0, EBREAK), 0, n)
    h.dr(dmi_req_word(2, PROGBUF1, TWO_CLI), 0, n)

    reqs = h.texts(A_REQ)
    assert reqs[0] == 'progbuf0 <= 0x00100073  ebreak'
    # A word holding two packed compressed instructions decodes as both.
    assert reqs[1] == 'progbuf1 <= 0x45814501  c.li a0, 0; c.li a1, 0'


def test_progbuf_read_result_is_disassembled(harness):
    pytest.importorskip('capstone')
    h = harness(abits=7)
    h.ir(IR_DMI)
    n = dmi_bits(7)
    h.dr(dmi_req_word(1, PROGBUF0), dmi_res_word(0), n)
    h.dr(dmi_req_word(0), dmi_res_word(0, EBREAK), n)

    assert h.texts(A_XACT) == ['progbuf0 => 0x00100073  ebreak']


def test_non_progbuf_writes_are_not_disassembled(harness):
    '''The same word written elsewhere is data, not an instruction.'''
    pytest.importorskip('capstone')
    h = harness(abits=7)
    h.ir(IR_DMI)
    h.dr(dmi_req_word(2, DMCONTROL, EBREAK), 0, dmi_bits(7))

    text = h.texts(A_REQ)[0]
    assert text.startswith('dmcontrol <= 0x00100073')
    assert 'ebreak' not in text


def test_disasm_option_off(harness):
    h = harness(abits=7, disasm='no')
    h.ir(IR_DMI)
    h.dr(dmi_req_word(2, PROGBUF0, EBREAK), 0, dmi_bits(7))
    assert h.texts(A_REQ) == ['progbuf0 <= 0x00100073']


def test_disassembly_degrades_without_capstone(harness, monkeypatch):
    '''The decoder must still work when capstone cannot be imported.'''
    monkeypatch.setattr(disasm, '_ENGINES', {32: None})
    monkeypatch.setattr(disasm, '_IMPORT_ERROR', 'ImportError: no capstone')

    h = harness(abits=7)
    h.ir(IR_DMI)
    h.dr(dmi_req_word(2, PROGBUF0, EBREAK), 0, dmi_bits(7))
    h.dr(dmi_req_word(2, PROGBUF1, EBREAK), 0, dmi_bits(7))

    assert h.texts(A_REQ) == ['progbuf0 <= 0x00100073',
                              'progbuf1 <= 0x00100073']
    # Report once, not per word.
    assert len([t for t in h.texts(A_ERR) if 'capstone' in t]) == 1


def test_disasm_helpers():
    pytest.importorskip('capstone')
    assert disasm.available(32)
    assert disasm.disassemble(EBREAK) == ['ebreak']
    assert disasm.disassemble(TWO_CLI) == ['c.li a0, 0', 'c.li a1, 0']
    assert disasm.format_word(EBREAK) == '0x00100073  ebreak'
    assert disasm.format_word(EBREAK) == '0x00100073  ebreak'   # cached


# --- layout invariants ------------------------------------------------------

def session(h):
    '''A capture touching every annotation class, for layout checks.'''
    n = dmi_bits(7)
    h.ir(IR_IDCODE)
    h.dr(0, 0x20000913, 32)
    h.ir(IR_DTMCS)
    h.dr(0, dtmcs_word(), 32)
    h.ir(IR_DMI)
    h.dr(dmi_req_word(2, PROGBUF0, EBREAK), dmi_res_word(0), n)
    h.dr(dmi_req_word(2, DMCONTROL, 0x80000001), dmi_res_word(0), n)
    h.dr(dmi_req_word(1, DMSTATUS), dmi_res_word(0), n)
    h.dr(dmi_req_word(0), dmi_res_word(0, 0x482), n)
    h.dr(dmi_req_word(1, DMSTATUS), dmi_res_word(3), n)      # -> busy
    h.ir(IR_DTMCS)
    h.dr(dtmcs_write_word(dmireset=True), dtmcs_word(), 32)


def test_no_row_ever_overlaps_itself(harness):
    '''TDI and TDO share a sample span, so they must live on separate rows.'''
    h = harness(abits=7)
    session(h)

    anns = h.anns()
    assert anns, 'expected some annotations'
    for name, _label, classes in Decoder.annotation_rows:
        spans = sorted((a[0], a[1]) for a in anns if a[2] in classes)
        for (_s1, e1), (s2, _e2) in zip(spans, spans[1:]):
            assert e1 <= s2, 'overlapping annotations in row %r' % name


def test_each_row_is_emitted_in_time_order(harness):
    '''Within a row, annotations come out left to right.'''
    h = harness(abits=7)
    session(h)

    anns = h.anns()
    for name, _label, classes in Decoder.annotation_rows:
        starts = [a[0] for a in anns if a[2] in classes]
        assert starts == sorted(starts), 'out-of-order row %r' % name


def test_a_scan_costs_at_most_two_annotations(harness):
    '''Annotation volume is the decoder's dominant cost - keep it bounded.

    Every put() crosses into libsigrokdecode, so a polling loop that emitted
    a handful of annotations per scan is what made large captures slow.
    '''
    h = harness(abits=7)
    h.ir(IR_DMI)
    n = dmi_bits(7)
    rounds = 20
    for _ in range(rounds):
        h.dr(dmi_req_word(1, DMSTATUS), dmi_res_word(0), n)
        h.dr(dmi_req_word(0), dmi_res_word(0, 0x482), n)

    scans = 2 * rounds
    assert len(h.anns()) <= 2 * scans + 1       # +1 for the IR scan


# --- per-register field decode ---------------------------------------------

def test_dmcontrol_write_shows_its_fields(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    h.dr(dmi_req_word(2, DMCONTROL, 0x80000001), 0, dmi_bits(7))
    assert h.texts(A_REQ) == ['dmcontrol <= 0x80000001 (haltreq, dmactive)']


def test_read_result_fields_use_the_register_the_read_named(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    n = dmi_bits(7)
    h.dr(dmi_req_word(1, DMSTATUS), dmi_res_word(0), n)
    h.dr(dmi_req_word(0), dmi_res_word(0, 0x00000482), n)
    assert h.texts(A_XACT) == \
        ['dmstatus => 0x00000482 (anyrunning, authenticated, version=0.13)']


def test_command_access_register(harness):
    h = harness(abits=7)
    h.ir(IR_DMI)
    # access_register, 32-bit, transfer + write, regno 0x1008 = s0.
    h.dr(dmi_req_word(2, 0x17, 0x00231008), 0, dmi_bits(7))

    assert h.texts(A_REQ) == ['command <= 0x00231008 (access_register, '
                              'aarsize=32, transfer, write, regno=s0)']


def test_fields_option_off(harness):
    h = harness(abits=7, fields='no')
    h.ir(IR_DMI)
    h.dr(dmi_req_word(2, DMCONTROL, 0x80000001), 0, dmi_bits(7))
    assert h.texts(A_REQ) == ['dmcontrol <= 0x80000001']


def test_short_annotation_text_is_offered(harness):
    '''Every annotation carries a compact alternative for tight zoom.'''
    h = harness(abits=7)
    h.ir(IR_DMI)
    h.dr(dmi_req_word(2, DMCONTROL, 0x80000001), 0, dmi_bits(7))
    texts = h.anns(A_REQ)[0][3]
    assert texts[-1] == 'dmcontrol'
    assert len(texts[-1]) < len(texts[0])


# --- field tables (unit) ----------------------------------------------------

def test_dmcontrol_hartsel_halves_are_recombined():
    '''hartsel is {hartselhi[15:6], hartsello[25:16]} - halves swapped.'''
    assert dm_fields.summarise(DMCONTROL, 3 << 16) == 'hartsel=3'
    assert dm_fields.summarise(DMCONTROL, (1 << 6) | (1 << 16)) == 'hartsel=1025'
    assert dm_fields.decode(DMCONTROL, 3 << 16) == [(6, 25, 'hartsel=3')]


def test_abstractcs_and_sbcs():
    assert dm_fields.summarise(0x16, (1 << 12) | (3 << 8) | 5) == \
        'busy, cmderr=exception, datacount=5'
    assert dm_fields.summarise(0x38, (1 << 21) | (3 << 12)) == \
        'sbbusy, sberror=alignment'


def test_command_variants():
    assert dm_fields.summarise(0x17, 0x00040000) == \
        'access_register, aarsize=0, postexec, regno=csr@0x000'
    assert dm_fields.summarise(0x17, 0x02371000).startswith('access_memory')
    assert dm_fields.summarise(0x17, 0x01000000) == 'quick_access'


def test_abstract_register_names():
    assert dm_fields.abstract_reg_name(0x1000) == 'zero'
    assert dm_fields.abstract_reg_name(0x1008) == 's0'
    assert dm_fields.abstract_reg_name(0x100a) == 'a0'
    assert dm_fields.abstract_reg_name(0x1020) == 'f0'
    assert dm_fields.abstract_reg_name(0x7b1) == 'dpc'
    assert dm_fields.abstract_reg_name(0x123) == 'csr@0x123'


def test_unknown_registers_have_no_layout():
    assert dm_fields.decode(0x20, 0xffffffff) == []      # progbuf0
    assert dm_fields.decode(None, 0xffffffff) == []
    assert dm_fields.summarise(0x20, 0xffffffff) is None
    assert dm_fields.summarise(DMCONTROL, 0) is None     # nothing set


def test_summaries_are_cached_but_bounded():
    dm_fields._SUMMARIES.clear()
    assert dm_fields.summarise(DMCONTROL, 0x80000001) == 'haltreq, dmactive'
    assert (DMCONTROL, 0x80000001) in dm_fields._SUMMARIES
    assert dm_fields.summarise(DMCONTROL, 0x80000001) == 'haltreq, dmactive'
    assert len(dm_fields._SUMMARIES) <= dm_fields._SUMMARY_LIMIT
