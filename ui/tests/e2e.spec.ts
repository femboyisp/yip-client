import { test, expect } from '@playwright/test';

test.describe('YIP Client E2E Lifecycle', () => {
  test('1. Initial render & branding: renders YIP, overlay address, zero emojis, and cryptographic badges', async ({ page }) => {
    await page.goto('/');

    // Verify strict branding
    const brandTitle = page.locator('aside span', { hasText: 'YIP' });
    await expect(brandTitle).toBeVisible();

    // Verify overlay IPv6 address
    await expect(page.getByText('fd00:yip:4f9a::2a')).toBeVisible();

    // Verify system nodes & protocols
    await expect(page.getByText('// CONTROL NODE')).toBeVisible();
    await expect(page.getByText('USERSPACE ENGINE')).toBeVisible();
    await expect(page.getByText('MESH SYNCHRONIZED')).toBeVisible();
    await expect(page.getByText('FROST / PQC-KEM')).toBeVisible();
    await expect(page.getByText('ML-KEM-512 (FIPS 203)')).toBeVisible();

    // Verify footer branding
    const footer = page.locator('footer');
    await expect(footer).toContainText('yip');
    await expect(footer).toContainText('ZERO-FRICTION PQC MESH OVERLAY');
    await expect(footer).toContainText('SECURITY: ML-KEM-512 + ED25519');

    // Strict Zero-Emoji Rule Verification: ensure UI does not contain emoji characters
    const bodyContent = await page.textContent('body');
    const emojiRegex = /[\u{1F300}-\u{1F9FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u;
    expect(bodyContent).not.toBeNull();
    expect(emojiRegex.test(bodyContent!)).toBe(false);
  });

  test('2. Connection toggle: toggles CONNECTED / DISCONNECTED and updates status indicators', async ({ page }) => {
    await page.goto('/');

    // Initially connected
    const toggleBtn = page.getByRole('button', { name: 'CONNECTED' });
    await expect(toggleBtn).toBeVisible();
    await expect(page.getByText('fd00:yip:4f9a::2a')).toBeVisible();
    await expect(page.getByText('● MESH ONLINE')).toBeVisible();

    // Click to disconnect
    await toggleBtn.click();

    // Verify disconnected state
    const disconnectedBtn = page.getByRole('button', { name: 'DISCONNECTED' });
    await expect(disconnectedBtn).toBeVisible();
    await expect(page.getByText('::/128 (OFFLINE)')).toBeVisible();
    await expect(page.getByText('○ DISCONNECTED')).toBeVisible();
    await expect(page.getByText('OFFLINE', { exact: true })).toBeVisible();
    await expect(page.getByText('// MESH OFFLINE — NO PEERS')).toBeVisible();

    // Click to reconnect
    await disconnectedBtn.click();

    // Verify reconnected state
    await expect(page.getByRole('button', { name: 'CONNECTED' })).toBeVisible();
    await expect(page.getByText('fd00:yip:4f9a::2a')).toBeVisible();
    await expect(page.getByText('● MESH ONLINE')).toBeVisible();
    await expect(page.getByText('MESH SYNCHRONIZED')).toBeVisible();
  });

  test('3. Profile switching: switches between saved mesh networks and reflects active profile', async ({ page }) => {
    await page.goto('/');

    // Verify default active profile is femboy-mesh
    await expect(page.getByText('NET: femboy-mesh-primary')).toBeVisible();

    // Click lab-quantum-net profile
    const labProfileBtn = page.getByRole('button', { name: /lab-quantum-net/i });
    await expect(labProfileBtn).toBeVisible();
    await labProfileBtn.click();

    // Verify active profile updated
    await expect(page.getByText('NET: lab-pqc-net')).toBeVisible();

    // Click us-east-exit profile
    const exitProfileBtn = page.getByRole('button', { name: /us-east-exit/i });
    await expect(exitProfileBtn).toBeVisible();
    await exitProfileBtn.click();

    // Verify active profile updated
    await expect(page.getByText('NET: us-east-egress')).toBeVisible();
  });

  test('4. Network enrollment modal: opens modal, enrolls new network, and switches to it', async ({ page }) => {
    await page.goto('/');

    // Check initial network count
    await expect(page.getByText('SAVED NETWORKS')).toBeVisible();
    await expect(page.getByText('[3]')).toBeVisible();

    // Open Enroll Mesh Network modal
    const joinBtn = page.getByRole('button', { name: /Join Network/i });
    await expect(joinBtn).toBeVisible();
    await joinBtn.click();

    // Verify modal is visible
    await expect(page.getByText('ENROLL MESH NETWORK')).toBeVisible();

    // Fill form
    await page.fill('#net-name', 'tokyo-edge-net');
    await page.fill('#net-id', 'net-tokyo-edge-99');
    await page.selectOption('#route-mode', 'SplitTunnel');

    // Submit form
    await page.getByRole('button', { name: 'Save Network' }).click();

    // Verify modal closed
    await expect(page.getByText('ENROLL MESH NETWORK')).not.toBeVisible();

    // Verify network count updated to 4
    await expect(page.getByText('[4]')).toBeVisible();

    // Verify new profile is active in UI
    await expect(page.getByText('tokyo-edge-net')).toBeVisible();
    await expect(page.getByText('NET: net-tokyo-edge-99')).toBeVisible();
  });

  test('5. Peer matrix and telemetry: displays active peers, direct/relay hops, latency, and throughput metrics', async ({ page }) => {
    await page.goto('/');

    // Check Telemetry & Equalizer Sparkline section
    await expect(page.getByText('THROUGHPUT & TELEMETRY')).toBeVisible();
    await expect(page.getByText('DOWN:')).toBeVisible();
    await expect(page.getByText('UP:')).toBeVisible();
    await expect(page.getByText('RTT:')).toBeVisible();
    await expect(page.getByText('FEC:')).toBeVisible();
    await expect(page.getByText('DAITA DEFENSE: ACTIVE')).toBeVisible();

    // Check Active Mesh Peers Matrix
    await expect(page.getByText('ACTIVE MESH PEERS')).toBeVisible();
    await expect(page.getByText('4 ONLINE')).toBeVisible();

    // Check peers
    await expect(page.getByText('core-relay-us-east')).toBeVisible();
    await expect(page.getByText('node-tokyo-edge')).toBeVisible();
    await expect(page.getByText('arch-workstation')).toBeVisible();
    await expect(page.getByText('hetzner-backup-gw')).toBeVisible();

    // Check transports
    const p2pBadges = page.getByText('P2P DIRECT');
    await expect(p2pBadges.first()).toBeVisible();
    const relayBadges = page.getByText('RELAY HOPS');
    await expect(relayBadges.first()).toBeVisible();

    // Check latency format
    await expect(page.getByText('12.4 ms')).toBeVisible();
    await expect(page.getByText('4.2 ms')).toBeVisible();
  });

  test('6. QR Invitation Generator & Modal: displays QR code with neon orange & OLED styling and allows copying ticket', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-write', 'clipboard-read']);
    await page.goto('/');

    // Locate the quick share button on the first profile
    const shareBtn = page.getByRole('button', { name: 'Share via QR Code' }).first();
    await expect(shareBtn).toBeAttached();
    await shareBtn.click({ force: true });

    // Verify modal is open and scoped
    const modal = page.locator('div.fixed').filter({ hasText: 'NETWORK INVITATION QR' });
    await expect(modal).toBeVisible();
    await expect(modal.getByText('femboy-mesh', { exact: true })).toBeVisible();
    await expect(modal.getByText('femboy-mesh-primary', { exact: true })).toBeVisible();

    // Verify vector QR SVG is rendered
    const qrSvg = modal.locator('svg').filter({ has: page.locator('path[fill="#ff6600"]') });
    await expect(qrSvg.first()).toBeVisible();

    // Click Copy Ticket button
    const copyBtn = modal.getByRole('button', { name: /Copy Ticket/i });
    await expect(copyBtn).toBeVisible();
    await copyBtn.click();
    await expect(modal.getByText('COPIED!')).toBeVisible();

    // Close modal
    await modal.getByRole('button', { name: 'Close' }).click();
    await expect(page.getByText('NETWORK INVITATION QR')).not.toBeVisible();
  });

  test('7. Import / Scan QR Tab: parses ticket URI, validates schema, and enrolls network', async ({ page }) => {
    await page.goto('/');

    // Open Enroll modal
    await page.getByRole('button', { name: /Join Network/i }).click();
    await expect(page.getByText('ENROLL MESH NETWORK')).toBeVisible();

    // Switch to Import / Scan QR tab
    await page.getByRole('button', { name: 'Import / Scan QR' }).click();

    // Input invalid string
    const ticketInput = page.locator('#ticket-input');
    await ticketInput.fill('invalid-data-payload');
    await expect(page.getByText(/Invalid Base64 ticket string|Corrupted/)).toBeVisible();

    // Input valid ticket URI
    const validTicketJson = JSON.stringify({
      v: 1,
      name: 'quantum-tokyo-link',
      network_id: 'tokyo-9988-pqc',
      route_mode: 'SplitTunnel',
      created_at: '2026-10-27T20:00:00Z',
    });
    const b64 = Buffer.from(validTicketJson).toString('base64');
    const validTicketUri = `yip://join?ticket=${b64}`;

    await ticketInput.fill(validTicketUri);

    // Verify decoded preview
    await expect(page.getByText('Valid Invitation Decoded')).toBeVisible();
    await expect(page.getByText('quantum-tokyo-link')).toBeVisible();
    await expect(page.getByText('tokyo-9988-pqc')).toBeVisible();

    // Click Enroll Network button
    await page.getByRole('button', { name: 'Enroll Network' }).click();

    // Verify modal closed and new network is enrolled and active
    await expect(page.getByText('ENROLL MESH NETWORK')).not.toBeVisible();
    await expect(page.getByText('[4]')).toBeVisible();
    await expect(page.getByText('quantum-tokyo-link')).toBeVisible();
    await expect(page.getByText('NET: tokyo-9988-pqc')).toBeVisible();
  });

  test('8. Camera Viewfinder: toggles camera viewfinder and handles camera controls', async ({ page }) => {
    // Mock getUserMedia on navigator.mediaDevices before navigating to page
    await page.addInitScript(() => {
      if (!navigator.mediaDevices) {
        (navigator as any).mediaDevices = {};
      }
      navigator.mediaDevices.getUserMedia = async () => {
        const canvas = document.createElement('canvas');
        canvas.width = 320;
        canvas.height = 240;
        const ctx = canvas.getContext('2d');
        if (ctx) {
          ctx.fillStyle = '#111';
          ctx.fillRect(0, 0, 320, 240);
        }
        return (canvas as any).captureStream ? (canvas as any).captureStream(25) : new MediaStream();
      };
    });

    await page.goto('/');

    // Open modal and switch to tab
    await page.getByRole('button', { name: /Join Network/i }).click();
    await page.getByRole('button', { name: 'Import / Scan QR' }).click();

    // Start camera
    const startCamBtn = page.getByRole('button', { name: 'Scan with Camera / Viewfinder' });
    await expect(startCamBtn).toBeVisible();
    await startCamBtn.click();

    // Viewfinder active
    await expect(page.getByText('SCANNING VIEWFINDER...')).toBeVisible();

    // Stop camera
    const stopCamBtn = page.getByRole('button', { name: 'Stop Camera' });
    await expect(stopCamBtn).toBeVisible();
    await stopCamBtn.click();

    // Viewfinder stopped
    await expect(page.getByText('SCANNING VIEWFINDER...')).not.toBeVisible();
    await expect(startCamBtn).toBeVisible();
  });
});
