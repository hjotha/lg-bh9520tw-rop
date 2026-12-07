# Base addresses and gadgets (A build BD9.748.00)

All addresses are absolute for the tested **A build** of firmware BD9.748.00. The A libc base was
observed in `/proc/521/maps` as **`0x408fe000`**. The B build is a different binary and is listed only
as history.

## Process / library bases

| Object | Base / address | Notes |
|---|---:|---|
| `bdpprog` A | `0x8000` | `ET_EXEC`, ~21 MB; no PIE |
| libpthread | `0x40026000` | first mapped lib after `ld-2.12.2.so` |
| libmtp | `0x40055000` | |
| libusb-0.1 | `0x40095000` | |
| libusb-1.0 | `0x400a0000` | |
| libstdc++ | `0x400b2000` | |
| libdl | `0x401d6000` | |
| libz | `0x401f0000` | |
| libcurl | `0x4020a000` | |
| libcares | `0x4024b000` | |
| libcrypto | `0x40288000` | |
| libssl | `0x403df000` | |
| libxml2 | **`0x4045d000`** | adder at `0x404aa0cc` |
| libc | **`0x408fe000`** | `system` at `0x40933214` |
| anonymous RWX scratch | `0x40a2a000–0x40a2d000` | `CMD`/`SCRATCH` |
| browser `lb4wk` libc | `0x42b9f000` | separate process |
| B build model libc | `0x4048d000` | **not** the live shell; history |

The loader maps `ld-2.12.2.so` at `0x40000000`; the libraries follow bottom-up. The A build loads many
extra libraries, which is why its libc is higher than the B model. Confirm the maps on your unit; do
not assume.

## Parser geometry

| Item | A build |
|---|---|
| Parser | `netupt_op_parse_response_be_data` (~`0x86c4xx`, Thumb) |
| `IMAGE_SIZE` copy | `0x86c638` → `r7+0x10` |
| Saved PC | `r7+0x34` (payload offset **36**) |
| Epilogue | `0x86c78e`: `mov sp,r7 ; add sp,#0x2c ; pop {r4,r7,pc}` |
| Digits helper | `0x86c310` (returns immediately for `'A'`) |
| `strncpy` (libc) | `0x40970260` | `BASE_LIBC + 0x72260`; see `flow_unicorn_test.py` |
| `system` | `0x40933214` = `0x20207235 + 0x2072bfdf` |
| Poweroff constants | `r0=0xfee1dead`, `r1=0x28121969`, `r2=0x4321fedc`, `r7=88` |

## Gadgets / primitives

| Name | Address | Instruction |
|---|---:|---|
| `POP5` | `0x4091d448` | `pop {r3,r4,r5,r6,r7,pc}` |
| `STORE` | `0x4092c764` | `str r6,[r5] ; pop {r3,r4,r5,r6,r7,pc}` |
| `ZERO` | `0x4098c624` | `mov r3,#0 ; str r4,[r0] ; stmib r0,{r3,r5} ; str r3,[r0,#12] ; str r3,[r0,#16] ; str r3,[r0,#20] ; pop {r4,r5,r6,r7,r8,pc}` |
| `MOVR0` | `0x4092bce0` | `mov r0,r5 ; pop {r3,r4,r5,r6,r7,pc}` |
| `LDRR0` | `0x4092c948` | `ldr r0,[sp,#4] ; add sp,sp,#12 ; pop {pc}` |
| `BLX` | `0x409ecc7c` | `blx r3 ; pop {r3,pc}` |
| `ADDER` | `0x404aa0cc` | `add r3,r4,r3 ; add r4,r4,r2 ; str r5,[r0] ; stmib r0,{r3,r4} ; pop {r4,r5,r6,pc}` (libxml2) |
| `CMD` | `0x40a2c450` | scratch; command |
| `SCRATCH` | `0x40a2c230` | adder scratch |

The final payload is **416 bytes / 95 words**; the command is 40 bytes + NUL at `CMD+40`. The payload
has no `& < >` and is valid UTF-8; Expat delivers one character-data callback.

## B-build history (do not mix)

| Item | B build |
|---|---|
| Parser | `0x11c240` |
| Saved PC | `r7+0x3c` (offset **40**) |
| Epilogue | `0x11c55e` |
| Model libc | `0x4048d000` |
| `popen` chain | 388-byte payload / 756-byte XML; validated in Unicorn; not the live app |

The B chain was built and tested first; the live update UI is the A build. The old B base fell inside
the A `libxml2`, which is why the live B payloads froze/crashed. The B files are kept as historical
context in `poc/netupt_unicorn_b.py`.
