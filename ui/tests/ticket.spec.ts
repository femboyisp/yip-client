import { test, expect } from '@playwright/test';
import { encodeTicket, decodeTicket, generateQrSvg, isValidNetworkId } from '../src/lib/ticket';

test.describe('Network Invitation Ticket & QR Code Engine', () => {
  test('encodes and decodes network ticket round-trip', () => {
    const input = {
      name: 'femboy-mesh-alpha',
      network_id: 'e4f892a0b1c2d3e4',
      route_mode: 'SplitTunnel' as const,
      endpoint: '198.51.100.42:443',
      seeds: ['node1.mesh.local:443', 'node2.mesh.local:443'],
    };

    const uri = encodeTicket(input);
    expect(uri.startsWith('yip://join?ticket=')).toBe(true);

    const decoded = decodeTicket(uri);
    expect(decoded.v).toBe(1);
    expect(decoded.name).toBe('femboy-mesh-alpha');
    expect(decoded.network_id).toBe('e4f892a0b1c2d3e4');
    expect(decoded.route_mode).toBe('SplitTunnel');
    expect(decoded.endpoint).toBe('198.51.100.42:443');
    expect(decoded.seeds).toEqual(['node1.mesh.local:443', 'node2.mesh.local:443']);
  });

  test('decodes direct JSON ticket payload', () => {
    const jsonStr = JSON.stringify({
      v: 1,
      name: 'lab-mesh',
      network_id: 'lab-pqc-net',
      route_mode: 'ExitNode',
      created_at: '2026-10-27T18:00:00Z',
    });

    const decoded = decodeTicket(jsonStr);
    expect(decoded.name).toBe('lab-mesh');
    expect(decoded.network_id).toBe('lab-pqc-net');
    expect(decoded.route_mode).toBe('ExitNode');
  });

  test('rejects corrupted or empty tickets with descriptive errors', () => {
    expect(() => decodeTicket('')).toThrow('Invitation ticket is empty');
    expect(() => decodeTicket('not-a-valid-b64-or-json@@@')).toThrow();
    expect(() => decodeTicket(JSON.stringify({ v: 1, name: '' }))).toThrow(
      'Ticket is missing valid network name'
    );
  });

  test('generates valid vector SVG QR markup with OLED black and neon orange styling', () => {
    const uri = encodeTicket({
      name: 'test-mesh',
      network_id: 'net-1234',
      route_mode: 'MeshOnly',
    });

    const svg = generateQrSvg(uri, { pixelSize: 6 });
    expect(svg.startsWith('<svg')).toBe(true);
    expect(svg.endsWith('</svg>')).toBe(true);
    expect(svg).toContain('fill="#000000"'); // OLED black background
    expect(svg).toContain('fill="#ff6600"'); // Neon orange QR modules
  });

  test('network IDs follow yip-core\'s rule', () => {
    for (const ok of ['sandbox-mesh', 'net-1', 'e4f892a0e4f892a0e4f892a0e4f892a0', 'A.b_c-d']) {
      expect(isValidNetworkId(ok)).toBe(true);
      expect(decodeTicket(JSON.stringify({ v: 1, name: 'n', network_id: ok })).network_id).toBe(ok);
    }
    for (const bad of [' net-1', 'net-1 ', 'net 1', '-net', 'n\u0435t', 'net\u202e1', 'a'.repeat(65)]) {
      expect(isValidNetworkId(bad)).toBe(false);
      expect(() => decodeTicket(JSON.stringify({ v: 1, name: 'n', network_id: bad }))).toThrow(/Invalid network ID/);
    }
    expect(() => decodeTicket('yip://join?net=sandbox%20mesh&name=x')).toThrow(/Invalid network ID/);
    expect(() =>
      encodeTicket({ name: 'n', network_id: 'net\u0435', route_mode: 'MeshOnly' })
    ).toThrow(/Invalid network ID/);
  });
});
