#!/usr/bin/env python3
"""Screenshot of the LG BH9520TW — OSD plane read from /dev/mem over SSH root.

Descoberta (07/12/2026):
  - /dev/fb0 e ocioso (todo zero); a UI e composta pelo engine GO em planos
    proprios, alocados do drv_mem (RAM reservada), lidos via /dev/mem.
  - Plano OSD de menus/UI: BGRA 1280x720x4, endereco fisico ~0x131CC554
    (localizado por diff de dumps na transicao screensaver->menu; validado
    com captura legivel do menu Setup/DISPLAY).
  - O endereco/fase do buffer pode variar por renderizacao (ha buffers
    obsoletos lingering na RAM). Se a captura vier deslocada (wrap
    horizontal), rode --find ou use --plane para apontar outra base.
  - O protetor de tela aparece no OSD como logo LG sobre fundo preto.
    No menu, o wallpaper vem de um plano de vídeo separado em NV12 tiled.

Uso:
  lg78-screenshot.py                  # captura OSD e adiciona wallpaper no menu
  lg78-screenshot.py -o /tmp/x.png    # caminho de saida
  lg78-screenshot.py --plane 0x...    # base fisica alternativa (int hex)
  lg78-screenshot.py --find           # procura plano vivo: le a janela OSD
                                      # 2x com 4s de intervalo e acha a
                                      # regiao que mudou (UI re-render) ou,
                                      # com mudanca de tela nessa janela,
                                      # a regiao do plano ativo; imprime base
  lg78-screenshot.py --raw ARQ        # salva tambem o BGRA bruto
  lg78-screenshot.py --wallpaper     # compõe o menu com o plano de fundo
  lg78-screenshot.py --no-wallpaper  # captura só o OSD

Dependencias: sshpass + Pillow + numpy.
"""
import argparse, subprocess, sys, time, os
import numpy as np
from PIL import Image

HOST = os.environ.get("LG78_SSH", "root@192.0.2.78")
PW = os.environ.get("LG78_SSH_PASS", "")
W, H = 1280, 720
ROWB = W * 4
PHASE_SEARCH_ROWS = 16
OSD_ZONE = (0x13000000, 0x13600000)   # janela onde o plano OSD mora
DEFAULT_BASE = 0x131C0000             # home/menus (fase pode variar; --find/--plane se deslocar)
MENU_BASE = 0x131CF040               # início do quadro transparente confirmado no menu HOME
MENU_PREFIX = bytes((3, 0, 0, 0)) * 64
WALLPAPER_BASE = 0x12891000
WALLPAPER_ROWS = 736                 # 720 linhas visíveis, alinhadas a blocos de 32
WALLPAPER_BYTES = W * WALLPAPER_ROWS * 3 // 2

def ssh_read(phys: int, size: int, bs: int = 5120) -> bytes:
    if phys % bs:
        bs = 4
    cmd = ["ssh", "-o", "StrictHostKeyChecking=no", HOST,
           f"dd if=/dev/mem bs={bs} skip={phys//bs} count={size//bs} 2>/dev/null"]
    if PW:
        cmd[0:0] = ["sshpass", "-p", PW]
    r = subprocess.run(cmd, capture_output=True)
    if len(r.stdout) < size:
        sys.exit(f"ERRO: leu {len(r.stdout)}/{size} bytes de /dev/mem @ {phys:#x}")
    return r.stdout[:size]

def decode(raw: bytes, wallpaper: Image.Image | None = None) -> Image.Image:
    im = np.frombuffer(raw, dtype=np.uint8).reshape(H, W, 4)
    if wallpaper is None:
        return Image.fromarray(im[:, :, [2, 1, 0]])
    osd = Image.fromarray(im[:, :, [2, 1, 0, 3]])
    return Image.alpha_composite(wallpaper.convert("RGBA"), osd).convert("RGB")

def untile_plane(data: np.ndarray, rows: int, tile_height: int) -> np.ndarray:
    return (data.reshape(rows // tile_height, W // 16, tile_height, 16)
            .transpose(0, 2, 1, 3).reshape(rows, W))

def decode_wallpaper(raw: bytes) -> Image.Image:
    data = np.frombuffer(raw, dtype=np.uint8)
    luma_size = W * WALLPAPER_ROWS
    y = untile_plane(data[:luma_size], WALLPAPER_ROWS, 32)[:H].astype(np.float32)
    uv = untile_plane(data[luma_size:], WALLPAPER_ROWS // 2, 16)[:H // 2]
    u = uv[:, ::2].repeat(2, axis=0).repeat(2, axis=1).astype(np.float32) - 128
    v = uv[:, 1::2].repeat(2, axis=0).repeat(2, axis=1).astype(np.float32) - 128
    # NV12 720p usa aqui a conversão BT.709 de faixa limitada.
    y = (y - 16) * 255 / 219
    rgb = np.stack((y + 1.793 * v, y - 0.213 * u - 0.533 * v, y + 2.112 * u), axis=-1)
    return Image.fromarray(rgb.round().clip(0, 255).astype(np.uint8))

def auto_phase(raw: bytes, base: int = DEFAULT_BASE) -> bytes:
    """Localiza o quadro BGRA antes de recorrer à costura de brilho."""
    d = np.frombuffer(raw, dtype=np.uint8)
    # A memória antes do quadro pode parecer uma faixa cinza quando lida como BGRA.
    opaque = d[3::4] == 255
    edges = np.flatnonzero(np.diff(opaque, prepend=False, append=False))
    for start, end in zip(edges[::2], edges[1::2]):
        if end - start == W * H:
            return raw[start * 4 : end * 4]

    # O HOME começa com pixels transparentes, depois da região cinza fora do OSD.
    offset = MENU_BASE - base
    frame_end = offset + H * ROWB
    if (base == DEFAULT_BASE and frame_end <= len(raw)
            and raw.startswith(MENU_PREFIX, offset)
            and np.mean((d[:ROWB] >= 124) & (d[:ROWB] <= 132)) > 0.95):
        return raw[offset:frame_end]

    if len(d) < (H + 1) * ROWB:
        return raw[:H * ROWB]
    im = d[: (H + 1) * ROWB].reshape(H + 1, W, 4)
    rgb = im[:H, :, :3].astype(np.float32).mean(axis=2)
    colmean = rgb.mean(axis=0)
    k = next((x for x in range(3, W - 2)
              if colmean[x] - colmean[x + 2] > 15 and colmean[x] > 20), None)
    if k is None:
        return raw[:H * ROWB]
    # constancia em linhas
    seams = set()
    for y in (100, 250, 450, 650):
        row = rgb[y]
        s = next((x for x in range(max(3, k - 40), min(W - 2, k + 40))
                  if row[x] > 20 and row[x + 1] < 10), None)
        if s is None:
            return raw[:H * ROWB]
        seams.add(s)
    if len(seams) != 1:
        return raw[:H * ROWB]
    k = seams.pop()
    return d[k * 4 : k * 4 + H * ROWB].tobytes()

def find_plane() -> int:
    lo, hi = OSD_ZONE
    print(f"procurando plano ativo em 0x{lo:08x}..0x{hi:08x} (2 leituras, 4s)...")
    a = np.frombuffer(ssh_read(lo, hi - lo, bs=65536), dtype=np.uint8)
    time.sleep(4)
    b = np.frombuffer(ssh_read(lo, hi - lo, bs=65536), dtype=np.uint8)
    diff = a != b
    BLK = 64 * 1024
    d = diff.reshape(len(diff) // BLK, BLK).mean(axis=1)
    cands = [i for i in range(len(d)) if d[i] > 0.02]
    if not cands:
        # sem mudanca: assume conteudo estatico na base padrao
        print("sem atividade na janela; usando base padrao")
        return DEFAULT_BASE
    groups = []
    for i in cands:
        if groups and i - groups[-1][1] <= 2:
            groups[-1][1] = i
        else:
            groups.append([i, i])
    big = max(groups, key=lambda g: g[1] - g[0])
    base = lo + big[0] * BLK
    print(f"regiao ativa: 0x{big[0]*BLK+lo:08x}-0x{(big[1]+1)*BLK+lo:08x}")
    print(f"dica: tente  --plane 0x{base:08x}  (ajuste a fase com a costura)")
    return DEFAULT_BASE

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--out")
    ap.add_argument("--plane", type=lambda x: int(x, 0))
    ap.add_argument("--find", action="store_true")
    ap.add_argument("--raw")
    ap.add_argument("--wallpaper", action=argparse.BooleanOptionalAction, default=None,
                    help="compõe o wallpaper automaticamente no menu; desative para capturar só o OSD")
    args = ap.parse_args()

    base = find_plane() if args.find else (args.plane or DEFAULT_BASE)
    raw = ssh_read(base, (H + PHASE_SEARCH_ROWS) * ROWB)
    raw = auto_phase(raw, base)
    wallpaper = None
    if args.wallpaper is True or (args.wallpaper is None and raw.startswith(MENU_PREFIX)):
        alpha = np.frombuffer(raw, dtype=np.uint8)[3::4]
        if alpha.min() == alpha.max():
            if args.wallpaper:
                sys.exit("ERRO: OSD sem transparência de menu; abra o menu e tente novamente")
        else:
            wallpaper = decode_wallpaper(ssh_read(WALLPAPER_BASE, WALLPAPER_BYTES, bs=4096))
    im = decode(raw, wallpaper)

    outdir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lg78-shots")
    os.makedirs(outdir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = args.out or os.path.join(outdir, f"lg78-{stamp}.png")
    im.save(out, optimize=True)
    if args.raw:
        open(args.raw, "wb").write(raw)

    a = np.frombuffer(raw, dtype=np.uint8).reshape(H, W, 4)
    brilho = a[:, :, :3].mean()
    estado = ("tela escura/standby/screensaver" if brilho < 8
              else "conteudo na tela")
    print(out)
    print(f"base=0x{base:08x} brilho_medio={brilho:.1f} ({estado})")

if __name__ == "__main__":
    main()
