import { renderSVG } from 'uqr';
import jsQR from 'jsqr';

export interface NetworkTicket {
  v: 1 | 2;
  name: string;
  network_id: string;
  route_mode: 'MeshOnly' | 'ExitNode' | 'SplitTunnel';
  endpoint?: string;
  seeds?: string[];
  created_at: string;
  overlay_ipv6?: string;
  ca_public?: string;
  cert?: string;
  roots?: string;
  local_private?: string;
  local_pq_seed?: string;
  member_sign_private?: string;
  obf_psk?: string;
}

function decodeBase64Payload(b64: string): string {
  const normalized = b64.trim().replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), '=');
  return typeof atob === 'function'
    ? decodeURIComponent(escape(atob(padded)))
    : Buffer.from(padded, 'base64').toString('utf-8');
}

export interface TicketPayloadInput {
  name: string;
  network_id: string;
  route_mode: 'MeshOnly' | 'ExitNode' | 'SplitTunnel';
  endpoint?: string;
  seeds?: string[];
}

/**
 * yip-core's network-ID rule (`is_valid_network_id`): 1 to 64 ASCII
 * letters, digits, '.', '_' or '-', starting with a letter or digit.
 * Whitespace, look-alike letters or anything else is refused.
 */
export function isValidNetworkId(id: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id);
}

const INVALID_NETWORK_ID = "Invalid network ID: use 1 to 64 letters, digits, '.', '_' or '-', starting with a letter or digit";

/**
 * Encodes network enrollment parameters into a portable Base64 URI string.
 */
export function encodeTicket(input: TicketPayloadInput): string {
  if (!isValidNetworkId(input.network_id.trim())) {
    throw new Error(INVALID_NETWORK_ID);
  }
  const ticket: NetworkTicket = {
    v: 1,
    name: input.name.trim(),
    network_id: input.network_id.trim(),
    route_mode: input.route_mode,
    endpoint: input.endpoint?.trim() || undefined,
    seeds: input.seeds?.filter((s) => s.trim().length > 0),
    created_at: new Date().toISOString(),
  };

  const jsonStr = JSON.stringify(ticket);
  // Universal base64 encoding (browser + node)
  const b64 =
    typeof btoa === 'function'
      ? btoa(unescape(encodeURIComponent(jsonStr)))
      : Buffer.from(jsonStr, 'utf-8').toString('base64');

  return `yip://join?ticket=${b64}`;
}

/**
 * Decodes and validates a raw ticket string, URL query, or Base64 payload.
 */
export function decodeTicket(raw: string): NetworkTicket {
  const cleaned = raw.trim();
  if (!cleaned) {
    throw new Error('Invitation ticket is empty');
  }

  let jsonStr = '';

  if (cleaned.startsWith('yip://')) {
    let url: URL;
    try {
      url = new URL(cleaned);
    } catch {
      throw new Error('Malformed yip:// invitation link');
    }
    // A parameter given twice is refused, as on the Rust side.
    const aliases: Record<string, string> = {
      network_id: 'net',
      networkid: 'net',
      route_mode: 'mode',
      routemode: 'mode',
    };
    const seen = new Set<string>();
    for (const key of url.searchParams.keys()) {
      const k = aliases[key.toLowerCase()] ?? key.toLowerCase();
      if (seen.has(k)) throw new Error(`Duplicate parameter '${k}' in yip:// link`);
      seen.add(k);
    }
    try {
      const ticketParam = url.searchParams.get('ticket');
      if (ticketParam) {
        jsonStr = decodeBase64Payload(ticketParam);
      } else {
        // Fallback to query params: name, net, mode
        const name = url.searchParams.get('name') || '';
        const net = url.searchParams.get('net') || url.searchParams.get('network_id') || '';
        const mode = (url.searchParams.get('mode') || 'MeshOnly') as NetworkTicket['route_mode'];
        // Through the same checks as every other ticket (network ID rule).
        jsonStr = JSON.stringify({
          v: 1,
          name: name || net,
          network_id: net,
          route_mode: mode === 'ExitNode' || mode === 'SplitTunnel' ? mode : 'MeshOnly',
        });
      }
    } catch {
      throw new Error('Malformed yip:// invitation link');
    }
  } else if (cleaned.startsWith('{')) {
    jsonStr = cleaned;
  } else {
    // Assume raw base64 string
    try {
      jsonStr = decodeBase64Payload(cleaned);
    } catch {
      throw new Error('Invalid Base64 ticket string');
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonStr);
  } catch {
    throw new Error('Corrupted invitation ticket JSON payload');
  }

  if (typeof parsed !== 'object' || parsed === null) {
    throw new Error('Invalid ticket structure');
  }

  const p = parsed as Record<string, unknown>;
  const name = typeof p.name === 'string' ? p.name.trim() : '';
  // Not trimmed: a network ID with whitespace is refused, not repaired.
  const network_id = typeof p.network_id === 'string' ? p.network_id : '';
  const rawMode = typeof p.route_mode === 'string' ? p.route_mode : 'MeshOnly';
  const route_mode: NetworkTicket['route_mode'] =
    rawMode === 'ExitNode' || rawMode === 'SplitTunnel' ? rawMode : 'MeshOnly';

  if (!name) {
    throw new Error('Ticket is missing valid network name');
  }
  if (!network_id.trim()) {
    throw new Error('Ticket is missing valid network ID');
  }
  if (!isValidNetworkId(network_id)) {
    throw new Error(INVALID_NETWORK_ID);
  }

  return {
    v: p.v === 2 ? 2 : 1,
    name,
    network_id,
    route_mode,
    endpoint: typeof p.endpoint === 'string' ? p.endpoint : undefined,
    seeds: Array.isArray(p.seeds) ? p.seeds.filter((s): s is string => typeof s === 'string') : undefined,
    created_at: typeof p.created_at === 'string' ? p.created_at : new Date().toISOString(),
    overlay_ipv6: typeof p.overlay_ipv6 === 'string' ? p.overlay_ipv6 : undefined,
    ca_public: typeof p.ca_public === 'string' ? p.ca_public : undefined,
    cert: typeof p.cert === 'string' ? p.cert : undefined,
    roots: typeof p.roots === 'string' ? p.roots : undefined,
    local_private: typeof p.local_private === 'string' ? p.local_private : undefined,
    local_pq_seed: typeof p.local_pq_seed === 'string' ? p.local_pq_seed : undefined,
    member_sign_private: typeof p.member_sign_private === 'string' ? p.member_sign_private : undefined,
    obf_psk: typeof p.obf_psk === 'string' ? p.obf_psk : undefined,
  };
}

/**
 * Generates high-contrast vector SVG QR code markup styled for OLED black (#000000)
 * and glowing neon orange (#ff6600) modules.
 */
export function generateQrSvg(
  ticket: string,
  options: { pixelSize?: number; margin?: number } = {}
): string {
  const pixelSize = options.pixelSize || 8;
  return renderSVG(ticket, {
    whiteColor: '#000000',
    blackColor: '#ff6600',
    pixelSize,
  });
}

/**
 * Scans an ImageData pixel buffer (from canvas, file upload, or camera frame) for QR code.
 */
export function scanQrCode(
  imageData: ImageData
): { data: string; ticket?: NetworkTicket; error?: string } | null {
  const code = jsQR(imageData.data, imageData.width, imageData.height, {
    inversionAttempts: 'dontInvert',
  });

  if (!code || !code.data) {
    return null;
  }

  try {
    const ticket = decodeTicket(code.data);
    return { data: code.data, ticket };
  } catch (err: unknown) {
    return {
      data: code.data,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
