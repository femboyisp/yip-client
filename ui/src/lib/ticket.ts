import { renderSVG } from 'uqr';
import jsQR from 'jsqr';

export interface NetworkTicket {
  v: 1;
  name: string;
  network_id: string;
  route_mode: 'MeshOnly' | 'ExitNode' | 'SplitTunnel';
  endpoint?: string;
  seeds?: string[];
  created_at: string;
}

export interface TicketPayloadInput {
  name: string;
  network_id: string;
  route_mode: 'MeshOnly' | 'ExitNode' | 'SplitTunnel';
  endpoint?: string;
  seeds?: string[];
}

/**
 * Encodes network enrollment parameters into a portable Base64 URI string.
 */
export function encodeTicket(input: TicketPayloadInput): string {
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
    try {
      const url = new URL(cleaned);
      const ticketParam = url.searchParams.get('ticket');
      if (ticketParam) {
        jsonStr =
          typeof atob === 'function'
            ? decodeURIComponent(escape(atob(ticketParam)))
            : Buffer.from(ticketParam, 'base64').toString('utf-8');
      } else {
        // Fallback to query params: name, net, mode
        const name = url.searchParams.get('name') || '';
        const net = url.searchParams.get('net') || url.searchParams.get('network_id') || '';
        const mode = (url.searchParams.get('mode') || 'MeshOnly') as NetworkTicket['route_mode'];
        return {
          v: 1,
          name,
          network_id: net,
          route_mode: mode === 'ExitNode' || mode === 'SplitTunnel' ? mode : 'MeshOnly',
          created_at: new Date().toISOString(),
        };
      }
    } catch {
      throw new Error('Malformed yip:// invitation link');
    }
  } else if (cleaned.startsWith('{')) {
    jsonStr = cleaned;
  } else {
    // Assume raw base64 string
    try {
      jsonStr =
        typeof atob === 'function'
          ? decodeURIComponent(escape(atob(cleaned)))
          : Buffer.from(cleaned, 'base64').toString('utf-8');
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
  const network_id = typeof p.network_id === 'string' ? p.network_id.trim() : '';
  const rawMode = typeof p.route_mode === 'string' ? p.route_mode : 'MeshOnly';
  const route_mode: NetworkTicket['route_mode'] =
    rawMode === 'ExitNode' || rawMode === 'SplitTunnel' ? rawMode : 'MeshOnly';

  if (!name) {
    throw new Error('Ticket is missing valid network name');
  }
  if (!network_id) {
    throw new Error('Ticket is missing valid network ID');
  }

  return {
    v: 1,
    name,
    network_id,
    route_mode,
    endpoint: typeof p.endpoint === 'string' ? p.endpoint : undefined,
    seeds: Array.isArray(p.seeds) ? p.seeds.filter((s): s is string => typeof s === 'string') : undefined,
    created_at: typeof p.created_at === 'string' ? p.created_at : new Date().toISOString(),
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
