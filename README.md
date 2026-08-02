# sigrokdecode-jtag-riscv

[![tests](https://github.com/gregdavill/sigrokdecoder-jtag-riscv/actions/workflows/tests.yml/badge.svg)](https://github.com/gregdavill/sigrokdecoder-jtag-riscv/actions/workflows/tests.yml)

A [libsigrokdecode][srd] protocol decoder that stacks on the stock `jtag`
decoder.

It reconstructs RISC-V External Debug transactions:
* DTM control (`dtmcs`) accesses 
* Debug Module Interface (`dmi`) reads/writes

Register contents are broken out into their named fields, and words written to
the Debug Module program buffer are disassembled as RISC-V instructions with
[capstone][cs]:

```
dmcontrol  <= 0x80000001 ok (haltreq, dmactive)
dmstatus   => 0x00000482 (anyrunning, authenticated, version=0.13)
progbuf0   <= 0x00100073  ebreak
command    <= 0x00261008 ok (access_register, aarsize=32, postexec, transfer, regno=s0)
abstractcs => 0x00001002 (busy, datacount=2)
```

[srd]: https://sigrok.org/wiki/Protocol_decoders
[cs]: https://www.capstone-engine.org/

## Install

```sh
pip install -e .          # pulls in capstone
```

Installing is optional, decoder is loaded from disk by path. But installing
will land capstone in the right place. See the caveat below.

## Use it with sigrok-cli

libsigrokdecode loads all decoders from one directory, so symlink this one in
alongside the installed set and point `SIGROKDECODE_DIR` at it:

```sh
sigrok-cli -i capture.sr \
    -P jtag:tck=D0:tms=D1:tdi=D2:tdo=D3,jtag_riscv \
    -A jtag_riscv=transactions:errors
```

`tools/run_sigrok_cli.sh` tests this against a generated capture.

## Options

| Option   | Default | Meaning                                                  |
|----------|---------|----------------------------------------------------------|
| `abits`  | `0`     | DMI address bits; `0` learns it from `dtmcs` read/observed DR width |
| `assoc`  | `yes`   | Pair each result with the request that produced it        |
| `fields` | `yes`   | Suffix each annotation with the register's set bit fields |
| `disasm` | `yes`   | Disassemble program buffer words                          |
| `xlen`   | `32`    | XLEN used for that disassembly                            |

## Annotation rows

Three rows, which between them hold the whole protocol:

| Row              | Contents                                                    |
|------------------|-------------------------------------------------------------|
| DMI requests     | the operation shifted in on TDI                             |
| DMI transactions | the result paired with with operation on TDO                |
| DMI errors       | busy/failed                                                 |

## Tests

```sh
pip install -e '.[dev]'
pytest                          # unit tests against synthetic jtag packets
tools/run_sigrok_cli.sh         # end-to-end against real libsigrokdecode
```

## License

BSD 3-Clause License. See [LICENSE](LICENSE)
