import zlib, struct, math

S = 512
SS = 3  # supersampling
W = S * SS

def inside_round_rect(x, y, x0, y0, x1, y1, r):
    if x < x0 or x > x1 or y < y0 or y > y1:
        return False
    cx = min(max(x, x0 + r), x1 - r)
    cy = min(max(y, y0 + r), y1 - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r

def color_at(x, y):
    # 背景：圆角矩形 + 竖向渐变（深蓝 -> 亮蓝）
    if not inside_round_rect(x, y, 8, 8, S - 8, S - 8, 104):
        return (0, 0, 0, 0)
    t = y / S
    bg = (int(31 + 20 * t), int(78 + 40 * t), int(180 + 55 * t), 255)
    # 锁梁：圆环
    dx, dy = x - 256, y - 236
    d = math.hypot(dx, dy)
    if y <= 250 and 150 <= d <= 196:
        return (255, 255, 255, 255)
    # 锁体
    if inside_round_rect(x, y, 152, 246, 360, 402, 34):
        # 钥匙孔
        if math.hypot(x - 256, y - 308) <= 24 or (abs(x - 256) <= 14 and 300 <= y <= 352):
            return bg
        return (255, 255, 255, 255)
    return bg

rows = []
for py in range(S):
    row = bytearray()
    for px in range(S):
        r = g = b = a = 0
        for sy in range(SS):
            for sx in range(SS):
                c = color_at(px + (sx + 0.5) / SS, py + (sy + 0.5) / SS)
                r += c[0]; g += c[1]; b += c[2]; a += c[3]
        n = SS * SS
        row += bytes((r // n, g // n, b // n, a // n))
    rows.append(bytes(row))

raw = b''.join(b'\x00' + row for row in rows)

def chunk(tag, data):
    return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data) & 0xffffffff)

png = b'\x89PNG\r\n\x1a\n'
png += chunk(b'IHDR', struct.pack('>IIBBBBB', S, S, 8, 6, 0, 0, 0))
png += chunk(b'IDAT', zlib.compress(raw, 9))
png += chunk(b'IEND', b'')

open('icon.png', 'wb').write(png)
print('icon.png', len(png), 'bytes')
