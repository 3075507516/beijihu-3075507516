// Minimal, zero-dependency ZIP archive writer (STORE method 0 with valid IEEE 802.3 CRC32).
// Works identically in browsers, Cloudflare Workers/Pages, and Node.js.

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Build an uncompressed (STORE) ZIP byte array from `[{ name, data }]`.
 * Compatible with Android Files, WireGuard for Android, macOS Archive Utility, and Windows Explorer.
 */
function getDosDateParts(date, timezone = '') {
  if (timezone) {
    try {
      const parts = new Intl.DateTimeFormat('en-US', {
        timeZone: timezone,
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false,
      }).formatToParts(date);
      const map = Object.fromEntries(parts.map((p) => [p.type, Number(p.value)]));
      if (Number.isFinite(map.year) && Number.isFinite(map.month) && Number.isFinite(map.day)) {
        const hour = Number.isFinite(map.hour) ? (map.hour === 24 ? 0 : map.hour) : date.getUTCHours();
        const minute = Number.isFinite(map.minute) ? map.minute : date.getUTCMinutes();
        const second = Number.isFinite(map.second) ? map.second : date.getUTCSeconds();
        return { year: map.year, month: map.month, day: map.day, hour, minute, second };
      }
    } catch {
      // fall through to local Date parts
    }
  }
  return {
    year: date.getFullYear(),
    month: date.getMonth() + 1,
    day: date.getDate(),
    hour: date.getHours(),
    minute: date.getMinutes(),
    second: date.getSeconds(),
  };
}

export function buildZipArchive(entries = [], options = {}) {
  const enc = new TextEncoder();
  const dp = getDosDateParts(new Date(), options?.timezone || '');
  const dosTime =
    ((dp.hour & 0x1f) << 11) |
    ((dp.minute & 0x3f) << 5) |
    ((dp.second >> 1) & 0x1f);
  const dosDate =
    (((Math.max(1980, dp.year) - 1980) & 0x7f) << 9) |
    ((dp.month & 0x0f) << 5) |
    (dp.day & 0x1f);

  const localParts = [];
  const centralParts = [];
  let offset = 0;
  let centralSize = 0;
  let count = 0;

  for (const entry of entries) {
    if (!entry || !entry.name) continue;
    const nameBytes = enc.encode(String(entry.name));
    const dataBytes =
      entry.data instanceof Uint8Array
        ? entry.data
        : enc.encode(String(entry.data ?? ''));
    const sum = crc32(dataBytes);
    const size = dataBytes.length;

    const localHeader = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(localHeader.buffer);
    lv.setUint32(0, 0x04034b50, true); // Local file header signature
    lv.setUint16(4, 20, true); // Version needed (2.0)
    lv.setUint16(6, 0x0800, true); // UTF-8 filename flag
    lv.setUint16(8, 0, true); // Compression method: 0 (STORE)
    lv.setUint16(10, dosTime, true);
    lv.setUint16(12, dosDate, true);
    lv.setUint32(14, sum, true);
    lv.setUint32(18, size, true);
    lv.setUint32(22, size, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true); // Extra field len
    localHeader.set(nameBytes, 30);

    localParts.push(localHeader, dataBytes);

    const centralHeader = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(centralHeader.buffer);
    cv.setUint32(0, 0x02014b50, true); // Central directory signature
    cv.setUint16(4, 20, true); // Version made by
    cv.setUint16(6, 20, true); // Version needed
    cv.setUint16(8, 0x0800, true); // UTF-8 flag
    cv.setUint16(10, 0, true); // Compression: STORE
    cv.setUint16(12, dosTime, true);
    cv.setUint16(14, dosDate, true);
    cv.setUint32(16, sum, true);
    cv.setUint32(20, size, true);
    cv.setUint32(24, size, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true); // Extra len
    cv.setUint16(32, 0, true); // Comment len
    cv.setUint16(34, 0, true); // Disk number
    cv.setUint16(36, 0, true); // Internal attrs
    cv.setUint32(38, 0, true); // External attrs
    cv.setUint32(42, offset, true); // Local header offset
    centralHeader.set(nameBytes, 46);

    centralParts.push(centralHeader);
    offset += localHeader.length + size;
    centralSize += centralHeader.length;
    count += 1;
  }

  const endRecord = new Uint8Array(22);
  const ev = new DataView(endRecord.buffer);
  ev.setUint32(0, 0x06054b50, true); // End of central directory signature
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, count, true);
  ev.setUint16(10, count, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);

  const out = new Uint8Array(offset + centralSize + endRecord.length);
  let cursor = 0;
  for (const part of localParts) {
    out.set(part, cursor);
    cursor += part.length;
  }
  for (const part of centralParts) {
    out.set(part, cursor);
    cursor += part.length;
  }
  out.set(endRecord, cursor);
  return out;
}
