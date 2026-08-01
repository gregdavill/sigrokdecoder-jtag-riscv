# This file is part of the libsigrokdecode-riscv-dmi project.
# SPDX-License-Identifier: BSD-3-Clause

'''
RISC-V External Debug DMI decoder.

Stacks on top of the 'jtag' protocol decoder and reconstructs DTM control
(dtmcs) accesses and Debug Module Interface (dmi) reads/writes, naming the
Debug Module register selected by each access and disassembling the RISC-V
instructions written to the Debug Module program buffer.
'''

from .pd import Decoder

__version__ = '0.1.0'
__all__ = ['Decoder']
