const LOOPBACK_IPS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

export function isTrustedLocalIp(ipRaw: string | undefined): boolean {
  const ip = (ipRaw ?? '').toLowerCase();
  if (!ip) return false;

  if (LOOPBACK_IPS.has(ip)) return true;

  // IPv4 private + common VPN ranges
  if (
    ip.startsWith('10.') ||
    ip.startsWith('::ffff:10.') ||
    ip.startsWith('192.168.') ||
    ip.startsWith('::ffff:192.168.') ||
    ip.startsWith('100.') ||
    ip.startsWith('::ffff:100.')
  ) {
    return true;
  }

  // 172.16.0.0/12
  const match172 = ip.match(/^(?:::ffff:)?172\.(\d{1,3})\./);
  if (match172) {
    const second = Number(match172[1]);
    if (second >= 16 && second <= 31) return true;
  }

  // IPv6 ULA (fc00::/7)
  if (ip.startsWith('fc') || ip.startsWith('fd')) return true;

  return false;
}
