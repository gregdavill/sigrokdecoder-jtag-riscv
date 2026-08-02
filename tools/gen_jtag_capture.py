#!/usr/bin/env python3
# This file is part of the sigrokdecode-jtag-riscv project.
# SPDX-License-Identifier: BSD-3-Clause

'''Generate a synthetic JTAG capture that exercises the RISC-V DTM.

Emits a raw logic file (one byte per sample, one bit per channel) that
sigrok-cli can replay through the real jtag decoder.

See tools/run_sigrok_cli.sh.

    D0 = TCK, D1 = TMS, D2 = TDI, D3 = TDO
'''

import argparse

TCK, TMS, TDI, TDO = 1, 2, 4, 8

# DTM instruction register values (5-bit IR).
IR_IDCODE, IR_DTMCS, IR_DMI = 0x01, 0x10, 0x11
IR_BITS = 5

ABITS = 7
DMI_BITS = ABITS + 34

# Debug Module registers.
DMCONTROL, DMSTATUS, ABSTRACTCS, COMMAND, PROGBUF0 = 0x10, 0x11, 0x16, 0x17, 0x20

EBREAK = 0x00100073

# access_register, 32-bit, transfer + postexec, regno 0x1008 (s0): read s0
# and then run the program buffer. The classic "load progbuf, fire command".
CMD_READ_S0_POSTEXEC = (2 << 20) | (1 << 18) | (1 << 17) | 0x1008


def dtmcs(version=1, abits=ABITS, dmistat=0, idle=5):
    return version | (abits << 4) | (dmistat << 10) | (idle << 12)


def dmi_req(op, address=0, data=0):
    return (address << 34) | ((data & 0xffffffff) << 2) | (op & 3)


def dmi_res(status=0, data=0):
    return ((data & 0xffffffff) << 2) | (status & 3)


class JtagWriter:
    '''Drives a TAP state machine and records the pin levels.'''

    def __init__(self, samples_per_level=2):
        self.buf = bytearray()
        self.n = samples_per_level

    def clock(self, tms, tdi=0, tdo=0):
        '''One TCK cycle. The decoder samples on the rising edge.'''
        level = (tms << 1) | (tdi << 2) | (tdo << 3)
        self.buf += bytes([level]) * self.n
        self.buf += bytes([level | TCK]) * self.n

    def reset(self):
        for _ in range(6):
            self.clock(1)           # -> TEST-LOGIC-RESET
        self.clock(0)               # -> RUN-TEST/IDLE

    def scan(self, is_ir, tdi_word, tdo_word, nbits):
        '''Shift one register, LSB first, from and back to RUN-TEST/IDLE.'''
        self.clock(1)               # -> SELECT-DR-SCAN
        if is_ir:
            self.clock(1)           # -> SELECT-IR-SCAN
        self.clock(0)               # -> CAPTURE-xR
        self.clock(0)               # -> SHIFT-xR
        for i in range(nbits):
            last = i == nbits - 1
            self.clock(1 if last else 0,
                       (tdi_word >> i) & 1, (tdo_word >> i) & 1)
        self.clock(1)               # EXIT1-xR -> UPDATE-xR
        self.clock(0)               # -> RUN-TEST/IDLE

    def ir(self, value):
        self.scan(True, value, IR_IDCODE, IR_BITS)

    def dr(self, tdi_word, tdo_word, nbits):
        self.scan(False, tdi_word, tdo_word, nbits)


def poll(j, rounds):
    '''A halt-polling loop - the bulk of any real debugger capture.'''
    for _ in range(rounds):
        j.dr(dmi_req(1, DMSTATUS), dmi_res(0), DMI_BITS)
        j.dr(dmi_req(0), dmi_res(0, 0x00000482), DMI_BITS)
        j.dr(dmi_req(1, ABSTRACTCS), dmi_res(0), DMI_BITS)
        j.dr(dmi_req(0), dmi_res(0, 0x02), DMI_BITS)


def build(rounds=0):
    '''A plausible debugger session: connect, poke the DM, load progbuf.'''
    j = JtagWriter()
    j.reset()

    # Read dtmcs to learn abits.
    j.ir(IR_DTMCS)
    j.dr(0, dtmcs(), 32)

    j.ir(IR_DMI)
    # Write dmcontrol (dmactive | haltreq), then collect the result.
    j.dr(dmi_req(2, DMCONTROL, 0x80000001), dmi_res(0), DMI_BITS)
    # Read dmstatus; its value arrives on the next scan.
    j.dr(dmi_req(1, DMSTATUS), dmi_res(0), DMI_BITS)
    j.dr(dmi_req(0), dmi_res(0, 0x00000482), DMI_BITS)
    # Load an ebreak into the program buffer.
    j.dr(dmi_req(2, PROGBUF0, EBREAK), dmi_res(0), DMI_BITS)
    j.dr(dmi_req(0), dmi_res(0), DMI_BITS)
    # Fire the abstract command that runs it, then poll abstractcs.
    j.dr(dmi_req(2, COMMAND, CMD_READ_S0_POSTEXEC), dmi_res(0), DMI_BITS)
    j.dr(dmi_req(1, ABSTRACTCS), dmi_res(0), DMI_BITS)
    j.dr(dmi_req(0), dmi_res(0, (1 << 12) | 0x02), DMI_BITS)   # busy
    # A busy result, then the dmireset that clears it.
    j.dr(dmi_req(1, DMSTATUS), dmi_res(3), DMI_BITS)
    j.ir(IR_DTMCS)
    j.dr(1 << 16, dtmcs(), 32)

    # Optional bulk, for benchmarking against capture-sized input.
    if rounds:
        j.ir(IR_DMI)
        poll(j, rounds)

    return j.buf


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('-o', '--output', default='jtag_riscv.bin')
    ap.add_argument('-r', '--rounds', type=int, default=0,
                    help='append N rounds of halt polling (4 scans each)')
    args = ap.parse_args()

    data = build(args.rounds)
    with open(args.output, 'wb') as f:
        f.write(data)
    print('wrote %s (%d samples)' % (args.output, len(data)))


if __name__ == '__main__':
    main()
