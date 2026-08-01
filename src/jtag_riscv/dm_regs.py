# This file is part of the sigrokdecode-jtag-riscv project.
# SPDX-License-Identifier: BSD-3-Clause

'''Static tables from the RISC-V External Debug specification.'''

# JTAG DTM instruction register values.
IR_MAP = {
    0x01: 'idcode',
    0x10: 'dtmcs',
    0x11: 'dmi',
    0x1f: 'bypass',
}

# dmi.op on jtag update
DMI_OP_IN = {0: 'nop', 1: 'read', 2: 'write', 3: 'reserved'}

# dmi.op on jtag capture
DMI_OP_OUT = {0: 'success', 1: 'reserved', 2: 'failed', 3: 'busy'}

DMI_OP_NOP, DMI_OP_READ, DMI_OP_WRITE = 0, 1, 2
DMI_STATUS_SUCCESS, DMI_STATUS_FAILED, DMI_STATUS_BUSY = 0, 2, 3

# The Debug Module registers whose contents get taken apart in dm_fields.py.
DM_DMCONTROL = 0x10
DM_DMSTATUS = 0x11
DM_HARTINFO = 0x12
DM_ABSTRACTCS = 0x16
DM_COMMAND = 0x17
DM_ABSTRACTAUTO = 0x18
DM_SBCS = 0x38

# Debug Module register map (selected by the dmi.address field).
DM_REGS = {
    0x10: 'dmcontrol',
    0x11: 'dmstatus',
    0x12: 'hartinfo',
    0x13: 'haltsum1',
    0x14: 'hawindowsel',
    0x15: 'hawindow',
    0x16: 'abstractcs',
    0x17: 'command',
    0x18: 'abstractauto',
    0x19: 'confstrptr0',
    0x1a: 'confstrptr1',
    0x1b: 'confstrptr2',
    0x1c: 'nextdm',
    0x30: 'authdata',
    0x32: 'dmcs2',
    0x34: 'haltsum2',
    0x35: 'haltsum3',
    0x37: 'sbaddress3',
    0x38: 'sbcs',
    0x39: 'sbaddress0',
    0x3a: 'sbaddress1',
    0x3b: 'sbaddress2',
    0x3c: 'sbdata0',
    0x3d: 'sbdata1',
    0x3e: 'sbdata2',
    0x3f: 'sbdata3',
    0x40: 'haltsum0',
}

# The data registers: data0..data11 at 0x04..0x0f
DATA_BASE, DATA_COUNT = 0x04, 12
DM_REGS.update({DATA_BASE + i: 'data%d' % i for i in range(DATA_COUNT)})

# The program buffer: progbuf0..progbuf15 at 0x20..0x2f
PROGBUF_BASE, PROGBUF_COUNT = 0x20, 16
DM_REGS.update({PROGBUF_BASE + i: 'progbuf%d' % i for i in range(PROGBUF_COUNT)})


def dm_reg_name(address):
    '''Name of the Debug Module register at 'address'.'''
    return DM_REGS.get(address, 'reg@0x%x' % address)


def progbuf_index(address):
    '''Program buffer slot for 'address', or None if it isn't one.'''
    if PROGBUF_BASE <= address < PROGBUF_BASE + PROGBUF_COUNT:
        return address - PROGBUF_BASE
    return None
