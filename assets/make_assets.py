"""Generates the figures of this write-up with the Python standard library only.
usage: python make_assets.py
Writes banner.svg, magic-bytes.svg, jpeg-markers.svg, exif.svg, stash.svg, board.svg.
The bytes are the ones visible in the hex dumps of the screenshots. Offsets, lengths, the JPEG marker walk, the sizes of the
parts of the file, the clock hands, the weekday and the coordinates are computed here and checked with assert against the
values written in the write-up and shown in the screenshots.
Palette: a blacked-out forensics bench (night green) with phosphor green, lantern amber, kraft paper and ribbon red."""
import datetime
import html
import math
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SANS = "'Segoe UI','Helvetica Neue',Arial,sans-serif"
MONO = "Consolas,'SFMono-Regular','Courier New',monospace"
BG1, BG2 = '#06110d', '#102a1d'
INK, MUTE, DIM = '#e9f6ee', '#93b5a3', '#5d7f6d'
PHOS, AMBER, RED, CYAN, KRAFT = '#6dff9a', '#ffb703', '#ff4d5e', '#4fd8ff', '#d6a96b'
CARD, DARK, LINE = '#0d1c15', '#040b08', '#254634'
MK = {PHOS: 'ph', AMBER: 'am', RED: 'rd', CYAN: 'cy', MUTE: 'mu', KRAFT: 'kr'}

# ---- the first 40 bytes of grid_dump after the repair (row 0 of the hex editor screenshot)
AFTER = bytes.fromhex('FFD8FFE0 00104A46 49460001 01000000 00000000 FFE10136 45786966 00004D4D 002A0000 00080006'.replace(' ', ''))
BEFORE = bytes([0, 0, 0]) + AFTER[3:]
assert len(AFTER) == 40 and AFTER[:3] == b'\xff\xd8\xff' and BEFORE[:3] == b'\x00\x00\x00'


def ascii_of(bs):
    return ''.join(chr(c) if 32 <= c < 127 else '.' for c in bs)


# xxd lines of screenshot 01 (first two lines of 16 bytes)
assert ' '.join(BEFORE[i:i + 2].hex() for i in range(0, 16, 2)) == '0000 00e0 0010 4a46 4946 0001 0100 0000'
assert ' '.join(BEFORE[i:i + 2].hex() for i in range(16, 32, 2)) == '0000 0000 ffe1 0136 4578 6966 0000 4d4d'
assert ascii_of(BEFORE[:16]) == '......JFIF......' and ascii_of(BEFORE[16:32]) == '.......6Exif..MM'
# what `file` says, read from the bytes
SEG_LEN = int.from_bytes(AFTER[4:6], 'big')
JFIF_VER = '%d.%02d' % (AFTER[11], AFTER[12])
DENSITY = '%dx%d' % (int.from_bytes(AFTER[14:16], 'big'), int.from_bytes(AFTER[16:18], 'big'))
assert AFTER[6:11] == b'JFIF\x00' and SEG_LEN == 16 and JFIF_VER == '1.01' and AFTER[13] == 0 and DENSITY == '0x0'
assert AFTER[30:32] == b'MM' and int.from_bytes(AFTER[32:34], 'big') == 42            # TIFF, big-endian, magic 42
IFD_OFF = int.from_bytes(AFTER[34:38], 'big')
ENTRIES = int.from_bytes(AFTER[38:40], 'big')
assert IFD_OFF == 8 and ENTRIES == 6 and 30 + IFD_OFF == 38                            # first directory starts at 0x26
assert 30 == 0x1E                                                                       # binwalk: TIFF data at offset 30 (0x1E)

# ---- the JPEG marker walk (positions and lengths read from the hex dump)
WALK = [(0x14, 'APP1', 0x136), (0x14C, 'DQT', 0x43), (0x191, 'DQT', 0x43), (0x1D6, 'SOF0', 0x11),
        (0x1E9, 'DHT', 0x1F), (0x20A, 'DHT', 0x7D), (0x289, 'DHT', 0x1F), (0x2AA, 'DHT', 0x71), (0x31D, 'SOS', 0x0C)]
MARKERS = [(0, 'SOI', None, 'FF D8'), (2, 'APP0', 16, 'FF E0')]
code = {'APP1': 'FF E1', 'DQT': 'FF DB', 'SOF0': 'FF C0', 'DHT': 'FF C4', 'SOS': 'FF DA'}
for pos, name, ln in WALK:
    MARKERS.append((pos, name, ln, code[name]))
for (p1, n1, l1, _), (p2, n2, l2, _) in zip(MARKERS, MARKERS[1:]):
    assert p2 == p1 + (2 if l1 is None else 2 + l1), (n1, hex(p1), n2, hex(p2))   # next marker = this one + 2 + length
SCAN_START = MARKERS[-1][0] + 2 + MARKERS[-1][2]
assert SCAN_START == 0x32B == 811
SOF_PREC, SOF_H, SOF_W, SOF_C = 8, 0x039C, 0x04B0, 3                                    # bytes 08 03 9C 04 B0 03 in the dump
assert (SOF_W, SOF_H) == (1200, 924)                                                    # file says 1200x924, components 3
# ---- sizes of the parts of the file
ZIP_AT, ZIP_END_REC, EOCD_LEN = 600587, 600837, 22
assert (ZIP_AT, ZIP_END_REC) == (0x92A0B, 0x92B05)
ZIP_END = ZIP_END_REC + EOCD_LEN
ZIP_LEN = ZIP_END - ZIP_AT
NOTE = 'GETBandits note: vault key is bl4ck0ut\n'
FILE_SIZE = 0x92B42
assert FILE_SIZE == 600898 and round(FILE_SIZE / 1000, 1) == 600.9                       # the image viewer shows 600.9 kB
assert ZIP_LEN == 272 and ZIP_END == 600859 and len(NOTE) == 39 and ZIP_END + len(NOTE) == FILE_SIZE
assert SCAN_START + (ZIP_AT - SCAN_START) + ZIP_LEN + len(NOTE) == FILE_SIZE
SCAN_LEN = ZIP_AT - SCAN_START
assert SCAN_LEN == 599776
ORDERS = 'GET Bandits C2 server: 10.10.13.37 | disable grid lockout to restore power\n'
assert len(ORDERS) == 75                                                                 # uncompressed size: 75
# ---- time and place
WHEN = datetime.datetime(2026, 12, 15, 3, 47, 22)
assert WHEN.strftime('%A') == 'Tuesday' and WHEN.strftime('%Y:%m:%d %H:%M:%S') == '2026:12:15 03:47:22'
LAT, LON = 51.5074, -0.1278
assert '%.6f' % LAT == '51.507400' and '%.6f' % abs(LON) == '0.127800'


def dms(v):
    d = int(abs(v))
    m = int((abs(v) - d) * 60)
    s = (abs(v) - d - m / 60) * 3600
    return d, m, round(s, 2)


LAT_DMS, LON_DMS = dms(LAT), dms(LON)
assert LAT_DMS == (51, 30, 26.64) and LON_DMS == (0, 7, 40.08)
KM_WEST = abs(LON) * 111.32 * math.cos(math.radians(LAT))
assert 8.8 < KM_WEST < 8.9


def esc(s):
    return html.escape(str(s), quote=False)


def T(x, y, s, size=14, fill=INK, weight='normal', anchor='start', fam=SANS, op=1):
    return ('<text x="%.1f" y="%.1f" font-family="%s" font-size="%s" font-weight="%s" fill="%s" fill-opacity="%s" '
            'text-anchor="%s">%s</text>') % (x, y, fam, size, weight, fill, op, anchor, esc(s))


def M(x, y, s, size=12, fill=INK, weight='normal', anchor='start', op=1):
    return T(x, y, s, size, fill, weight, anchor, MONO, op)


def R(x, y, w, h, fill='none', stroke=None, sw=1.2, rx=10, op=1, extra=''):
    st = ' stroke="%s" stroke-width="%s"' % (stroke, sw) if stroke else ''
    return '<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="%s" fill="%s" fill-opacity="%s"%s %s/>' % (x, y, w, h, rx, fill, op, st, extra)


def L(x1, y1, x2, y2, stroke, sw=1.5, dash=None, op=1, extra=''):
    d = ' stroke-dasharray="%s"' % dash if dash else ''
    return '<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="%s" stroke-opacity="%s"%s stroke-linecap="round" %s/>' % (x1, y1, x2, y2, stroke, sw, op, d, extra)


def P(d, fill='none', stroke=None, sw=1.5, op=1, extra=''):
    st = ' stroke="%s" stroke-width="%s"' % (stroke, sw) if stroke else ''
    return '<path d="%s" fill="%s" fill-opacity="%s"%s stroke-linecap="round" stroke-linejoin="round" %s/>' % (d, fill, op, st, extra)


def C(cx, cy, r, fill='none', stroke=None, sw=1.2, op=1):
    st = ' stroke="%s" stroke-width="%s"' % (stroke, sw) if stroke else ''
    return '<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s" fill-opacity="%s"%s/>' % (cx, cy, r, fill, op, st)


def pill(x, y, w, h, label, color, tc=BG1, size=12):
    return R(x, y, w, h, color, None, 0, h / 2) + M(x + w / 2, y + h / 2 + size * 0.36, label, size, tc, 'bold', 'middle')


def poly(pts, fill, stroke=None, sw=1, op=1):
    return P('M ' + ' L '.join('%.1f,%.1f' % p for p in pts) + ' Z', fill, stroke, sw, op)


def mark(i, color):
    return ('<marker id="%s" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            '<path d="M0,0 L10,5 L0,10 z" fill="%s"/></marker>') % (i, color)


def svg(w, h, body, title):
    marks = '\n'.join(mark(MK[c], c) for c in MK)
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="%s">\n'
            '<defs>\n<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="%s"/><stop offset="1" stop-color="%s"/></linearGradient>\n'
            '<radialGradient id="glow"><stop offset="0" stop-color="%s" stop-opacity="0.6"/><stop offset="1" stop-color="%s" stop-opacity="0"/></radialGradient>\n'
            '<linearGradient id="sky" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#bfe8ff"/><stop offset="1" stop-color="#4cc1e6"/></linearGradient>\n'
            '<pattern id="dots" width="28" height="28" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1.2" fill="#ffffff" fill-opacity="0.05"/></pattern>\n'
            '<clipPath id="all"><rect width="%d" height="%d" rx="18"/></clipPath>\n%s\n</defs>\n'
            '<g clip-path="url(#all)">\n<rect width="%d" height="%d" fill="url(#bg)"/><rect width="%d" height="%d" fill="url(#dots)"/>\n%s\n</g>\n</svg>\n') % (
        w, h, w, h, esc(title), BG1, BG2, AMBER, AMBER, w, h, marks, w, h, w, h, body)


def save(name, w, h, body, title):
    with open(os.path.join(HERE, name), 'w', encoding='utf-8', newline='\n') as f:
        f.write(svg(w, h, ''.join(body) if isinstance(body, list) else body, title))


# ================================================================ banner: a gift that was never a gift
def banner():
    W, H = 1200, 440
    b = []
    # a skyline with the lights going out
    xs = [(560, 70, 90), (640, 54, 130), (700, 80, 70), (790, 60, 110), (860, 66, 60), (1040, 70, 100), (1118, 60, 140), (1170, 40, 80)]
    for i, (x, w, h) in enumerate(xs):
        b.append(R(x, 440 - h, w, h, '#0b1a13', '#16301f', 1, 0))
        for r in range(int(h // 18)):
            for c in range(int(w // 16)):
                lit = (i * 7 + r * 3 + c * 5) % 6 == 0
                b.append(R(x + 8 + c * 16, 440 - h + 8 + r * 18, 6, 8, AMBER if lit else '#10261a', None, 0, 1, 0.9 if lit else 1))
    ox, oy, s = 905, 292, 40

    def P3(x, y, z):
        return (ox + (x - y) * 0.866 * s, oy + (x + y) * 0.5 * s - z * s)
    a, bb, h = 3.0, 3.0, 2.2
    b.append('<ellipse cx="%d" cy="%d" rx="150" ry="52" fill="#000" fill-opacity="0.45"/>' % (ox, oy + 130))
    b.append(C(ox, oy - 40, 190, 'url(#glow)', None, 0, 0.35))
    b.append(poly([P3(0, bb, 0), P3(a, bb, 0), P3(a, bb, h), P3(0, bb, h)], '#a97b46'))
    b.append(poly([P3(a, 0, 0), P3(a, bb, 0), P3(a, bb, h), P3(a, 0, h)], '#8c6234'))
    b.append(poly([P3(0, 0, h), P3(a, 0, h), P3(a, bb, h), P3(0, bb, h)], '#dcb67c'))
    y1, y2 = bb / 2 - 0.24, bb / 2 + 0.24
    x1, x2 = a / 2 - 0.24, a / 2 + 0.24
    b.append(poly([P3(a, y1, 0), P3(a, y2, 0), P3(a, y2, h), P3(a, y1, h)], '#c2303f'))
    b.append(poly([P3(x1, bb, 0), P3(x2, bb, 0), P3(x2, bb, h), P3(x1, bb, h)], '#d93a4c'))
    b.append(poly([P3(0, y1, h), P3(a, y1, h), P3(a, y2, h), P3(0, y2, h)], RED))
    b.append(poly([P3(x1, 0, h), P3(x2, 0, h), P3(x2, bb, h), P3(x1, bb, h)], RED))
    cx, cy = P3(a / 2, bb / 2, h)
    # the photo that comes out of the box
    b.append('<g transform="rotate(-6 %.1f %.1f)">' % (cx, cy))
    px, py, pw, ph = cx - 72, cy - 190, 144, 168
    b.append(R(px - 5, py - 5, pw + 10, ph + 10, '#f3f7f2', None, 0, 4))
    b.append(R(px, py, pw, ph, 'url(#sky)', None, 0, 2))
    b.append(poly([(px, py + 120), (px + pw, py + 100), (px + pw, py + ph), (px, py + ph)], '#a3b520'))
    b.append(R(px + 34, py + 70, 62, 46, '#c4412f', None, 0, 2))
    b.append(R(px + 50, py + 48, 22, 26, '#c4412f', None, 0, 2))
    b.append(R(px + 76, py + 26, 8, 54, '#f3f7f2', None, 0, 2))
    b.append(R(px + 90, py + 36, 6, 44, '#d94a3a', None, 0, 2))
    for k in range(3):
        b.append(R(px + 40 + k * 18, py + 82, 9, 10, '#ffe8a3', None, 0, 1))
    b.append(M(px + pw / 2, py + ph - 44, 'OPERATION-BLACKOUT', 8.6, '#d3202f', 'bold', 'middle'))
    b.append('</g>')
    # the bow
    for sgn in (-1, 1):
        b.append('<ellipse cx="%.1f" cy="%.1f" rx="36" ry="16" fill="#ff6a79" stroke="#c2303f" stroke-width="2" transform="rotate(%d %.1f %.1f)"/>' % (cx + sgn * 34, cy - 12, sgn * 28, cx + sgn * 34, cy - 12))
    b.append(C(cx, cy - 8, 11, '#ff8a96', '#c2303f', 2))
    # the tag with the lock
    tx, ty = ox + 96, oy + 74
    b.append(L(P3(a, 0.4, 1.1)[0], P3(a, 0.4, 1.1)[1], tx + 18, ty + 4, '#c9b48a', 1.6))
    b.append('<g transform="rotate(12 %d %d)">' % (tx + 40, ty + 24))
    b.append(R(tx, ty, 80, 42, KRAFT, '#8a6a3a', 1.4, 4))
    b.append(C(tx + 12, ty + 9, 3, '#3a2a14'))
    b.append(M(tx + 40, ty + 19, 'orders.txt', 10.5, '#2a1c0c', 'bold', 'middle'))
    b.append(R(tx + 32, ty + 28, 16, 9, '#2a1c0c', None, 0, 2))
    b.append(P('M %d,%d v -4 a 4,4 0 0 1 8,0 v 4' % (tx + 36, ty + 28), 'none', '#2a1c0c', 2))
    b.append('</g>')
    # hex dust
    seed = 7
    for i in range(22):
        seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
        x = 560 + seed % 620
        seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
        y = 30 + seed % 230
        if abs(x - ox) < 170 and y > 80:
            continue
        txt = ['FF D8 FF', 'E0', '4A 46', '49 46', '00', 'PK', '4D 4D', 'FF E1'][i % 8]
        b.append('<text x="%d" y="%d" font-family="%s" font-size="12" fill="%s" fill-opacity="0.2">%s<animate attributeName="fill-opacity" values="0.1;0.6;0.1" dur="%.1fs" begin="-%.1fs" repeatCount="indefinite"/></text>' % (x, y, MONO, PHOS, txt, 3 + (i % 5) * 0.9, i * 0.7))
    b.append(T(60, 142, 'UNWRAP', 64, INK, '800'))
    b.append(T(60, 206, 'THE EVIDENCE', 54, PHOS, '800'))
    b.append(T(62, 250, 'TRYHACKME  /  ADVENT OF CYBER 2026, DAY 17', 13, INK, 'bold'))
    b.append(T(62, 276, 'A wiped header, a hidden zip and one blacked-out city', 14.5, MUTE))
    b.append(pill(60, 304, 100, 30, '10 SHOTS', PHOS, BG1, 12))
    b.append(pill(170, 304, 142, 30, '3 BYTES FIXED', AMBER, BG1, 12))
    b.append(pill(322, 304, 130, 30, '1 HIDDEN ZIP', RED, '#ffffff', 12))
    b.append(M(62, 412, 'exploitcartel', 13, DIM, 'bold'))
    save('banner.svg', W, H, b, 'A kraft paper gift box with a red ribbon and a photo of a power plant coming out of it, a tag marked orders.txt and a skyline with the lights going out')


# ================================================================ three bytes
ROLE = [None] * 40
for i in range(0, 3):
    ROLE[i] = 'sig'
ROLE[3] = 'marker'
ROLE[4] = ROLE[5] = 'len'
for i in range(6, 11):
    ROLE[i] = 'jfif'
for i in range(11, 18):
    ROLE[i] = 'dens'
ROLE[18] = ROLE[19] = 'thumb'
for i in range(20, 22):
    ROLE[i] = 'marker'
ROLE[22] = ROLE[23] = 'len'
for i in range(24, 30):
    ROLE[i] = 'exif'
for i in range(30, 34):
    ROLE[i] = 'tiff'
for i in range(34, 40):
    ROLE[i] = 'ifd'
RCOL = {'sig': PHOS, 'marker': AMBER, 'len': MUTE, 'jfif': CYAN, 'dens': '#8fe3c4', 'thumb': DIM, 'exif': KRAFT, 'tiff': KRAFT, 'ifd': DIM}


def byte_row(bs, x0, y, cw, before):
    g = []
    for i, v in enumerate(bs):
        col = RCOL[ROLE[i]]
        if before and ROLE[i] == 'sig':
            col = RED
        x = x0 + i * cw
        g.append(R(x, y, cw - 2, 30, col, col, 1.2, 4, 0.16))
        g.append(M(x + (cw - 2) / 2, y + 20, '%02X' % v, 11, INK, 'bold', 'middle'))
        ch = chr(v) if 32 <= v < 127 else '.'
        g.append(M(x + (cw - 2) / 2, y + 46, ch, 11, MUTE if ch == '.' else INK, 'normal', 'middle'))
    return ''.join(g)


def magic_bytes():
    W, H = 1000, 660
    b = [T(40, 50, 'THREE BYTES BETWEEN "data" AND A PICTURE', 22, INK, '800'),
         T(40, 74, 'the first 40 bytes of grid_dump, before and after the repair, as the hex editor shows them', 13, MUTE)]
    x0, cw = 60, 22
    for k, (lab, bs, yy, bef, col) in enumerate((('BEFORE  file says: data', BEFORE, 130, True, RED), ('AFTER  file says: JPEG image data', AFTER, 250, False, PHOS))):
        b.append(R(30, yy - 36, 940, 118, CARD, col, 1.8, 14))
        b.append(M(50, yy - 14, lab, 12, col, 'bold'))
        b.append(M(x0, yy + 16 - 6 + 0, '', 1))
        b.append(byte_row(bs, x0, yy, cw, bef))
        b.append(M(x0, yy + 76, 'offset 0x00', 10, DIM))
        b.append(M(x0 + 39 * cw + 18, yy + 76, '0x27', 10, DIM, 'normal', 'end'))
    b.append(R(x0 - 2, 126, 3 * cw, 38, 'none', RED, 2.4, 6))
    b.append(R(x0 - 2, 246, 3 * cw, 38, 'none', PHOS, 2.4, 6))
    b.append(M(x0 + 3 * cw + 8, 392 - 150, '', 1))
    # legend
    lg = [('signature', PHOS), ('marker', AMBER), ('length', MUTE), ('JFIF text', CYAN), ('version, units, density', '#8fe3c4'), ('Exif / TIFF header', KRAFT)]
    x = 40
    for t, c in lg:
        b.append(R(x, 392, 14, 14, c, None, 0, 3, 0.9))
        b.append(T(x + 20, 404, t, 11.5, MUTE))
        x += 28 + len(t) * 6.4 + 18
    # how file reads the bytes
    b.append(T(40, 440, 'HOW file READS THEM (bytes taken from the dump, decoded by the script)', 14, INK, 'bold'))
    rows = [(AFTER[0:3], PHOS, 'JPEG image data', 'FF D8 FF: the signature, the only part that was wiped'),
            (AFTER[11:13], '#8fe3c4', 'JFIF standard %s' % JFIF_VER, '01 01 after "JFIF" and a zero byte'),
            (AFTER[13:14], '#8fe3c4', 'aspect ratio', 'units byte 00: no unit, only a ratio'),
            (AFTER[14:18], '#8fe3c4', 'density %s' % DENSITY, 'two 16-bit values, both zero'),
            (AFTER[4:6], MUTE, 'segment length %d' % SEG_LEN, '00 10: the JFIF block is 16 bytes long'),
            (AFTER[30:34], KRAFT, 'TIFF image data, big-endian', '4D 4D ("MM") and 00 2A, at offset %d = 0x%X' % (30, 30)),
            (AFTER[38:40], DIM, 'direntries=%d' % ENTRIES, '00 06: six tags in the first directory, at 0x%X' % (30 + IFD_OFF))]
    for i, (bs, col, words, why) in enumerate(rows):
        y = 456 + i * 28
        b.append(R(40, y, 920, 24, col, None, 0, 6, 0.08))
        b.append(M(54, y + 17, ' '.join('%02X' % v for v in bs), 12, col, 'bold'))
        b.append(L(190, y + 12, 224, y + 12, MUTE, 1.6, None, 1, 'marker-end="url(#mu)"'))
        b.append(M(236, y + 17, words, 12, INK, 'bold'))
        b.append(T(520, y + 17, why, 12, MUTE))
    save('magic-bytes.svg', W, H, b, 'The first 40 bytes of the file before and after the repair with the three wiped signature bytes highlighted, and how the file command reads the bytes')


# ================================================================ marker walk
def jpeg_markers():
    W, H = 1000, 700
    b = [T(40, 50, 'WALKING THE JPEG HEADER', 22, INK, '800'),
         T(40, 74, 'every segment starts with FF and a code, then its length: the next marker is where this one ends', 13, MUTE)]
    cols = {'SOI': PHOS, 'APP0': CYAN, 'APP1': KRAFT, 'DQT': MUTE, 'SOF0': AMBER, 'DHT': '#8fe3c4', 'SOS': RED}
    x0, x1, by = 40, 960, 112
    sc = (x1 - x0) / SCAN_START
    b.append(R(x0 - 2, by - 2, x1 - x0 + 4, 48, CARD, LINE, 1.6, 8))
    for i, (pos, name, ln, mk) in enumerate(MARKERS):
        end = MARKERS[i + 1][0] if i + 1 < len(MARKERS) else SCAN_START
        xa, xb = x0 + pos * sc, x0 + end * sc
        b.append(R(xa, by, xb - xa - 1, 44, cols[name], None, 0, 2, 0.85))
        if xb - xa > 34:
            b.append(M((xa + xb) / 2, by + 27, name, 11, BG1, 'bold', 'middle'))
    b.append(M(x0, by + 64, 'offset 0', 10.5, DIM))
    b.append(M(x1, by + 64, '0x%X = %d, where the picture data begins' % (SCAN_START, SCAN_START), 10.5, DIM, 'normal', 'end'))
    # table
    hy = 214
    for t, x in (('OFFSET', 44), ('BYTES', 140), ('SEGMENT', 250), ('LENGTH', 340), ('NEXT MARKER AT', 410), ('WHAT IT HOLDS', 650)):
        b.append(M(x, hy, t, 10, DIM, 'bold'))
    what = {'SOI': 'start of image', 'APP0': 'JFIF block: version 1.01, no density',
            'APP1': 'Exif: the TIFF block with date and GPS', 'DQT': 'quantisation table (compression)',
            'SOF0': 'frame header: 8 bits, %d x %d, %d components' % (SOF_W, SOF_H, SOF_C),
            'DHT': 'Huffman table (compression)', 'SOS': 'start of scan: picture data follows'}
    for i, (pos, name, ln, mk) in enumerate(MARKERS):
        y = hy + 12 + i * 29
        nxt = MARKERS[i + 1][0] if i + 1 < len(MARKERS) else SCAN_START
        b.append(R(36, y, 928, 25, cols[name], None, 0, 6, 0.09))
        b.append(R(36, y, 5, 25, cols[name], None, 0, 2))
        b.append(M(48, y + 17, '0x%03X' % pos, 12, INK, 'bold'))
        b.append(M(140, y + 17, mk, 12, cols[name], 'bold'))
        b.append(M(250, y + 17, name, 12, INK, 'bold'))
        b.append(M(340, y + 17, 'none' if ln is None else '%d' % ln, 12, INK))
        b.append(M(410, y + 17, ('0x%03X' % nxt) + ('' if ln is None else '  = 0x%X + 2 + %d' % (pos, ln)), 11.5, MUTE))
        b.append(T(650, y + 17, what[name], 12, MUTE))
    # whole file
    fy = 580
    b.append(T(40, fy, 'THE WHOLE FILE ADDS UP', 14, INK, 'bold'))
    parts = [('header', SCAN_START, '0x32B', CYAN), ('picture data', SCAN_LEN, 'up to 0x92A0B', MUTE), ('zip archive', ZIP_LEN, '272', AMBER), ('note', len(NOTE), '39', RED)]
    x = 40
    for i, (lab, n, sub, col) in enumerate(parts):
        w = 178 if i < 3 else 150
        b.append(R(x, fy + 14, w, 64, CARD, col, 2, 10))
        b.append(M(x + 12, fy + 36, lab, 11, col, 'bold'))
        b.append(T(x + 12, fy + 62, '{:,}'.format(n), 19, INK, '800'))
        if i < 3:
            b.append(M(x + w + 5, fy + 52, '+' if i < 2 else '+', 16, MUTE, 'bold', 'middle'))
        x += w + 12 + (10 if i < 3 else 0)
    b.append(M(x + 4, fy + 52, '=', 16, MUTE, 'bold'))
    b.append(R(x + 22, fy + 14, 150, 64, '#10251a', PHOS, 2, 10))
    b.append(M(x + 34, fy + 36, 'file size', 11, PHOS, 'bold'))
    b.append(T(x + 34, fy + 62, '{:,}'.format(FILE_SIZE), 19, INK, '800'))
    assert SCAN_START + SCAN_LEN + ZIP_LEN + len(NOTE) == FILE_SIZE
    save('jpeg-markers.svg', W, H, b, 'The header of the JPEG drawn to scale as a band of segments with a table of markers, lengths and next positions, and the sizes of the four parts of the file')


# ================================================================ exif
def exif():
    W, H = 1000, 640
    b = [T(40, 50, 'WHEN AND WHERE, FROM ONE EXIF BLOCK', 22, INK, '800'),
         T(40, 74, 'the 310-byte Exif segment holds a time stamp and a GPS position, and exiftool prints them', 13, MUTE)]
    # time card
    b.append(R(40, 100, 300, 330, CARD, AMBER, 2, 16))
    b.append(M(58, 126, 'DateTimeOriginal', 12, AMBER, 'bold'))
    b.append(R(62, 146, 110, 118, '#f3f7f2', None, 0, 8))
    b.append(R(62, 146, 110, 30, RED, None, 0, 8))
    b.append(R(62, 160, 110, 16, RED, None, 0, 0))
    b.append(M(117, 167, WHEN.strftime('%b').upper() + ' ' + str(WHEN.year), 12, '#ffffff', 'bold', 'middle'))
    b.append(T(117, 222, str(WHEN.day), 44, '#10251a', '800', 'middle'))
    b.append(M(117, 250, WHEN.strftime('%A').upper(), 12, '#10251a', 'bold', 'middle'))
    cx, cy, r = 250, 206, 52
    b.append(C(cx, cy, r, '#0a1510', AMBER, 3))
    for k in range(12):
        a = math.radians(k * 30)
        b.append(L(cx + (r - 8) * math.sin(a), cy - (r - 8) * math.cos(a), cx + (r - 2) * math.sin(a), cy - (r - 2) * math.cos(a), MUTE, 2))
    ha = math.radians((WHEN.hour % 12 + WHEN.minute / 60 + WHEN.second / 3600) * 30)
    ma = math.radians((WHEN.minute + WHEN.second / 60) * 6)
    sa = math.radians(WHEN.second * 6)
    b.append(L(cx, cy, cx + 28 * math.sin(ha), cy - 28 * math.cos(ha), INK, 4))
    b.append(L(cx, cy, cx + 40 * math.sin(ma), cy - 40 * math.cos(ma), INK, 3))
    b.append(L(cx, cy, cx + 44 * math.sin(sa), cy - 44 * math.cos(sa), RED, 1.6))
    b.append(C(cx, cy, 3.5, AMBER))
    b.append(R(58, 290, 268, 52, NAVY if False else DARK, None, 0, 10))
    b.append(M(192, 322, WHEN.strftime('%Y:%m:%d %H:%M:%S'), 17, AMBER, 'bold', 'middle'))
    b.append(T(58, 372, 'The weekday is computed from the date,', 12, MUTE))
    b.append(T(58, 390, 'and the viewer in Figure 8 shows the same:', 12, MUTE))
    b.append(T(58, 408, 'Tue, 15 December 2026, 03:47:22.', 12, INK, 'bold'))
    # conversion card
    b.append(R(360, 100, 290, 330, CARD, CYAN, 2, 16))
    b.append(M(378, 126, 'GPSPosition', 12, CYAN, 'bold'))
    b.append(T(378, 158, 'default exiftool view (computed):', 12, MUTE))
    b.append(R(376, 168, 258, 58, DARK, None, 0, 10))
    b.append(M(390, 192, '%d deg %d\' %.2f" N' % LAT_DMS, 12.5, INK, 'bold'))
    b.append(M(390, 214, '%d deg %d\' %.2f" W' % LON_DMS, 12.5, INK, 'bold'))
    b.append(L(505, 232, 505, 258, MUTE, 2, None, 1, 'marker-end="url(#mu)"'))
    b.append(T(378, 276, 'with -c "%.6f" (decimal degrees):', 12, MUTE))
    b.append(R(376, 286, 258, 58, DARK, None, 0, 10))
    b.append(M(390, 310, '%.6f N' % LAT, 12.5, PHOS, 'bold'))
    b.append(M(390, 332, '%.6f W' % abs(LON), 12.5, PHOS, 'bold'))
    b.append(T(378, 372, 'map form: N and E are plus,', 12, MUTE))
    b.append(T(378, 390, 'S and W are minus:', 12, MUTE))
    b.append(M(378, 414, '%.6f, %.6f' % (LAT, LON), 14, AMBER, 'bold'))
    # map frame
    fx, fy, fw, fh = 680, 120, 260, 260
    lat0, lat1, lon0, lon1 = 51.44, 51.58, -0.19, 0.035
    b.append(R(670, 100, 290, 330, CARD, PHOS, 2, 16))
    b.append(M(688, 126, 'WHERE (not a real map)', 12, PHOS, 'bold'))
    fx, fy = 685, 140
    b.append(R(fx, fy, fw, fh, DARK, LINE, 1.6, 6))
    for k in range(1, 6):
        b.append(L(fx + k * fw / 6, fy, fx + k * fw / 6, fy + fh, LINE, 1, '3 4', 0.7))
        b.append(L(fx, fy + k * fh / 6, fx + fw, fy + k * fh / 6, LINE, 1, '3 4', 0.7))
    mx = fx + (0 - lon0) / (lon1 - lon0) * fw
    px = fx + (LON - lon0) / (lon1 - lon0) * fw
    py = fy + (lat1 - LAT) / (lat1 - lat0) * fh
    b.append(L(mx, fy, mx, fy + fh, AMBER, 2, '6 5'))
    b.append(M(mx - 4, fy + 14, 'lon 0', 10, AMBER, 'bold', 'end'))
    b.append(L(px, py, mx, py, MUTE, 1.6, '2 3'))
    b.append(C(px, py, 16, 'url(#glow)', None, 0, 0.9))
    b.append(P('M %.1f,%.1f c -9,-16 -14,-22 -14,-31 a 14,14 0 1 1 28,0 c 0,9 -5,15 -14,31 z' % (px, py), RED, '#ffffff', 1.6))
    b.append(C(px, py - 31, 5, '#ffffff'))
    b.append(M(px - 2, py + 22, '%.4f, %.4f' % (LAT, LON), 10.5, INK, 'bold', 'middle'))
    kmpx = fw / ((lon1 - lon0) * 111.32 * math.cos(math.radians(LAT)))
    b.append(L(fx + 12, fy + fh - 14, fx + 12 + 2 * kmpx, fy + fh - 14, INK, 2.4))
    b.append(M(fx + 18 + 2 * kmpx, fy + fh - 10, '2 km', 10, INK))
    b.append(M(688, 420, 'about %.1f km west of lon 0' % KM_WEST, 11.5, PHOS, 'bold'))
    # footer
    b.append(R(40, 452, 920, 150, CARD, LINE, 1.6, 14))
    b.append(T(60, 484, 'WHAT THE BLOCK SAYS, AND WHAT IT CANNOT PROVE', 14, INK, 'bold'))
    notes = [(AMBER, 'The file claims it was taken on a Tuesday, 15 December 2026 at 03:47:22.'),
             (PHOS, 'The position is about %.1f km west of the Greenwich meridian, at %.4f N: central London.' % (KM_WEST, LAT)),
             (RED, 'Both values are fields in the file: anyone can write or change them, so they are leads, not proof.')]
    for i, (col, t) in enumerate(notes):
        y = 512 + i * 28
        b.append(C(66, y - 4, 5, col))
        b.append(T(82, y, t, 13, MUTE if i < 2 else INK))
    save('exif.svg', W, H, b, 'A calendar page and a clock showing the time stamp, the conversion of the GPS position from degrees minutes seconds to decimal, and a small plane with a pin west of the zero meridian')


# ================================================================ the stash
def stash():
    W, H = 1000, 720
    b = [T(40, 50, 'A ZIP HIDING AT THE END OF A PICTURE', 22, INK, '800'),
         T(40, 74, 'a JPEG viewer stops reading at the end of the picture, so whatever comes after it is never shown', 13, MUTE)]
    steps = [('1', 'strings', 'prints the words: orders.txt twice and the note', PHOS), ('2', 'binwalk', 'finds a zip that starts at %s' % '{:,}'.format(ZIP_AT), AMBER),
             ('3', 'unzip -P', 'opens it with the password from the note', RED)]
    for i, (n, cmd, sub, col) in enumerate(steps):
        x = 40 + i * 316
        b.append(R(x, 98, 296, 68, CARD, col, 2, 12))
        b.append(C(x + 28, 132, 15, col)); b.append(M(x + 28, 137, n, 14, BG1, 'bold', 'middle'))
        b.append(M(x + 54, 124, cmd, 14, col, 'bold'))
        b.append(T(x + 54, 146, sub, 11.5, MUTE))
        if i < 2:
            b.append(L(x + 298, 132, x + 314, 132, MUTE, 2, None, 1, 'marker-end="url(#mu)"'))
    # tail map
    b.append(T(40, 204, 'THE LAST %d BYTES OF THE FILE, TO SCALE' % (FILE_SIZE - ZIP_AT), 14, INK, 'bold'))
    tx0, tx1, ty = 50, 950, 232
    tot = FILE_SIZE - ZIP_AT
    scx = (tx1 - tx0) / tot
    segs = [(0, ZIP_END_REC - ZIP_AT, 'zip entry and central directory', AMBER), (ZIP_END_REC - ZIP_AT, ZIP_END - ZIP_AT, 'end record', '#ff8a3d'), (ZIP_END - ZIP_AT, tot, 'note', RED)]
    for a, z, lab, col in segs:
        xa, xb = tx0 + a * scx, tx0 + z * scx
        b.append(R(xa, ty, xb - xa - 1.5, 54, col, None, 0, 3, 0.85))
        b.append(M((xa + xb) / 2, ty + 32, lab if xb - xa > 150 else '', 11.5, BG1, 'bold', 'middle'))
    b.append(M(tx0 + (ZIP_END - ZIP_AT) * scx + (tot - (ZIP_END - ZIP_AT)) * scx / 2, ty + 32, '39 B', 11.5, BG1, 'bold', 'middle'))
    b.append(M(tx0 + (ZIP_END_REC - ZIP_AT + EOCD_LEN / 2) * scx, ty + 32, '%d B' % EOCD_LEN, 11.5, BG1, 'bold', 'middle'))
    ticks = [(0, ZIP_AT, 'zip starts', 'start'), (ZIP_END_REC - ZIP_AT, ZIP_END_REC, 'end record', 'middle'), (ZIP_END - ZIP_AT, ZIP_END, 'note starts', 'middle'), (tot, FILE_SIZE, 'file ends', 'end')]
    for off, absv, lab, anc in ticks:
        x = tx0 + off * scx
        b.append(L(x, ty + 54, x, ty + 70, MUTE, 1.6))
        b.append(M(x, ty + 86, '{:,}'.format(absv), 11, INK, 'bold', anc))
        b.append(M(x, ty + 101, '0x%X' % absv, 10, DIM, 'normal', anc))
        b.append(T(x, ty + 116, lab, 11, MUTE, 'normal', anc))
    b.append(T(40, ty + 150, 'zip: %d bytes (from %s to %s).  note: %d bytes, the text plus a newline.  Together they end exactly at the file size.' % (ZIP_LEN, '{:,}'.format(ZIP_AT), '{:,}'.format(ZIP_END), len(NOTE)), 12, MUTE))
    # evidence bag
    bx, by = 40, 410
    b.append('<ellipse cx="%d" cy="%d" rx="160" ry="14" fill="#000" fill-opacity="0.4"/>' % (bx + 160, by + 282))
    b.append(P('M %d,%d L %d,%d L %d,%d L %d,%d Z' % (bx + 20, by + 30, bx + 300, by + 30, bx + 316, by + 270, bx + 4, by + 270), '#2b1f12', None, 0, 0.0))
    b.append(P('M %d,%d L %d,%d L %d,%d L %d,%d Z' % (bx + 20, by + 24, bx + 300, by + 24, bx + 318, by + 270, bx + 2, by + 270), KRAFT, '#8a6a3a', 2))
    b.append(L(bx + 20, by + 46, bx + 300, by + 46, '#8a6a3a', 2, '6 5'))
    b.append(R(bx + 12, by + 8, 296, 22, '#c4934f', '#8a6a3a', 2, 3))
    b.append(M(bx + 160, by + 24, 'EVIDENCE', 12, '#2a1c0c', 'bold', 'middle'))
    b.append(R(bx + 50, by + 70, 220, 100, '#f3ead6', '#8a6a3a', 1.6, 4))
    b.append(M(bx + 62, by + 96, 'ITEM  orders.txt', 12.5, '#2a1c0c', 'bold'))
    b.append(M(bx + 62, by + 118, 'inside: grid_dump', 11, '#2a1c0c'))
    b.append(M(bx + 62, by + 138, 'stored: 86 B  text: %d B' % len(ORDERS), 11, '#2a1c0c'))
    b.append(M(bx + 62, by + 158, 'state: encrypted', 11, '#a3182a', 'bold'))
    b.append(R(bx + 80, by + 190, 160, 56, '#fff3c4', '#8a6a3a', 1.6, 6))
    b.append(L(bx + 160, by + 190, bx + 160, by + 176, '#8a6a3a', 1.6))
    b.append(C(bx + 160, by + 176, 4, '#8a6a3a'))
    b.append(M(bx + 160, by + 214, 'password', 10.5, '#2a1c0c', 'normal', 'middle'))
    b.append(M(bx + 160, by + 234, 'bl4ck0ut', 15, '#2a1c0c', 'bold', 'middle'))
    # terminal
    b.append(R(390, 410, 570, 190, DARK, LINE, 2, 12))
    b.append(R(390, 410, 570, 26, '#0f2419', None, 0, 12)); b.append(R(390, 424, 570, 12, '#0f2419', None, 0, 0))
    for i, c in enumerate((RED, AMBER, PHOS)):
        b.append(C(408 + i * 16, 423, 4.5, c))
    b.append(M(480, 427, 'ubuntu@tryhackme: ~/Desktop', 10.5, MUTE))
    lines = [('$ unzip -P bl4ck0ut grid_dump', INK, 'bold'), ('Archive:  grid_dump', MUTE, 'normal'),
             ('warning [grid_dump]:  %d extra bytes at beginning or within zipfile' % ZIP_AT, AMBER, 'normal'),
             ('  (attempting to process anyway)', AMBER, 'normal'), ('  inflating: orders.txt', MUTE, 'normal'),
             ('$ cat orders.txt', INK, 'bold'), (ORDERS.strip(), PHOS, 'bold')]
    for i, (t, col, w) in enumerate(lines):
        b.append(M(406, 458 + i * 20, t, 11, col, w))
    b.append(R(390, 616, 570, 84, CARD, AMBER, 1.6, 12))
    b.append(T(408, 642, 'The warning is the same number as binwalk\'s offset: unzip found', 12, INK, 'bold'))
    b.append(T(408, 662, 'the zip %s bytes into the file, behind the picture, and went on anyway.' % '{:,}'.format(ZIP_AT), 12, INK, 'bold'))
    b.append(T(408, 684, 'The decrypted text is %d characters plus a newline = %d bytes.' % (len(ORDERS) - 1, len(ORDERS)), 11.5, MUTE))
    save('stash.svg', W, H, b, 'The last 311 bytes of the file drawn to scale with the zip archive and the password note, an evidence bag for orders.txt with the password tag, and the terminal output of unzip')


# ================================================================ the board
def board():
    W, H = 1000, 760
    b = [T(40, 50, 'THE CASE BOARD', 22, INK, '800'),
         T(40, 74, 'ten answers pinned in the order they were found, joined by one red string', 13, MUTE)]
    b.append(R(30, 96, 940, 640, '#0f2218', '#2c5a40', 3, 16))
    tags = [('TASK 2', 'file reported', 'data'), ('TASK 2', 'true file type', 'JPEG image'), ('TASK 2', 'signature restored', 'FF D8 FF'),
            ('TASK 2', 'operation name', 'OPERATION-BLACKOUT'), ('TASK 3', 'taken at', '2026:12:15 03:47:22'), ('TASK 3', 'city', 'London'),
            ('TASK 4', 'archive password', 'bl4ck0ut'), ('TASK 4', 'hidden file type', 'Zip'), ('TASK 4', 'C2 server IP', '10.10.13.37'),
            ('TASK 4', 'disable to restore power', 'grid lockout')]
    tw, th = 200, 126
    pos = []
    for i in range(4):
        pos.append((60 + i * 224, 140))
    for i in range(3):
        pos.append((60 + (2 - i) * 224 + 112, 340))
    for i in range(3):
        pos.append((60 + i * 224 + 112, 540))
    pins = [(x + tw / 2, y + 12) for x, y in pos]
    d = 'M %.1f,%.1f' % pins[0]
    for i in range(1, 10):
        (xa, ya), (xb, yb) = pins[i - 1], pins[i]
        mx, my = (xa + xb) / 2, (ya + yb) / 2 + 34
        d += ' Q %.1f,%.1f %.1f,%.1f' % (mx, my, xb, yb)
    b.append(P(d, 'none', '#7a1a26', 5, 0.55, 'transform="translate(0 3)"'))
    b.append(P(d, 'none', RED, 2.6, 1))
    for i, ((x, y), (task, lab, ans)) in enumerate(zip(pos, tags)):
        rot = (-2.2, 1.6, -1.2, 2.0, -1.8, 1.4, -1.4, 2.2, -1.6, 1.2)[i]
        last = i == 9
        fill = '#ffcf5c' if last else KRAFT
        b.append('<g transform="rotate(%.1f %.1f %.1f)">' % (rot, x + tw / 2, y + th / 2))
        b.append(R(x + 3, y + 5, tw, th, '#000', None, 0, 8, 0.35))
        b.append(R(x, y, tw, th, fill, '#8a6a3a', 1.6, 8))
        b.append(M(x + 14, y + 38, task, 10.5, '#5a3c14', 'bold'))
        b.append(M(x + tw - 14, y + 38, '%02d' % (i + 1), 10.5, '#5a3c14', 'bold', 'end'))
        b.append(T(x + 14, y + 62, lab, 12.5, '#3a2a14'))
        size = 14 if len(ans) < 17 else 12.5
        b.append(M(x + 14, y + 96, ans, size, '#1a1005', 'bold'))
        b.append('</g>')
        px_, py_ = pins[i]
        b.append(C(px_, py_, 7, RED, '#7a1a26', 1.6))
        b.append(C(px_ - 2, py_ - 2, 2, '#ffd0d5'))
    b.append(M(500, 722, 'every one of these is also in the table of final answers', 11, DIM, 'normal', 'middle'))
    save('board.svg', W, H, b, 'A case board with ten kraft paper tags pinned in order and joined by a red string, from the first file type to the grid lockout')


if __name__ == '__main__':
    banner()
    magic_bytes()
    jpeg_markers()
    exif()
    stash()
    board()
    print('ok')
