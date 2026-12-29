import { test, expect } from '@playwright/test';

test.describe('YIP Client E2E Lifecycle', () => {
  test('1. Initial render & branding: renders YIP, overlay address, zero emojis, and cryptographic badges', async ({ page }) => {
    await page.goto('/');

    // Demo mocks answer only in the browser preview, under a visible banner (#110).
    await expect(page.getByTestId('preview-banner')).toBeVisible();

    // Verify strict branding
    const brandTitle = page.locator('aside span', { hasText: 'YIP' });
    await expect(brandTitle).toBeVisible();

    // Verify overlay IPv6 address
    await expect(page.getByText('fd00:yip:4f9a::2a').first()).toBeVisible();

    // Verify system nodes & protocols
    await expect(page.getByText('// CONTROL NODE')).toBeVisible();
    await expect(page.getByText('USERSPACE ENGINE')).toBeVisible();
    await expect(page.getByText('YIPD CONNECTED')).toBeVisible();
    await expect(page.getByText(/(?:ML-KEM-768|ML-KEM-512) \(FIPS 203\)/).first()).toBeVisible();

    // Verify footer branding
    const footer = page.locator('footer');
    await expect(footer).toContainText('yip');
    await expect(footer).toContainText('ZERO-FRICTION PQC MESH OVERLAY');
    // The browser preview's demo telemetry reports ML-KEM-768.
    await expect(footer).toContainText(/KEM: ML-KEM-(?:768|512)/);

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
    await expect(page.getByText('fd00:yip:4f9a::2a').first()).toBeVisible();
    await expect(page.getByText('● MESH ONLINE')).toBeVisible();

    // Click to disconnect
    await toggleBtn.click();

    // Verify disconnected state
    const disconnectedBtn = page.getByRole('button', { name: 'DISCONNECTED' });
    await expect(disconnectedBtn).toBeVisible();
    await expect(page.getByText('::/128 (OFFLINE)')).toBeVisible();
    await expect(page.getByText('○ DISCONNECTED')).toBeVisible();
    await expect(page.locator('header').getByText('OFFLINE')).toBeVisible();
    await expect(page.getByText('// MESH OFFLINE — NO PEERS', { exact: true })).toBeVisible();
    // Disconnect detaches the app from yipd; the tunnel stays up under yipd (#52).
    await expect(page.getByTestId('tunnel-notice')).toContainText('DETACHED FROM YIPD');
    await expect(page.getByTestId('tunnel-notice')).toContainText('keeps running under the yipd service');

    // Click to reconnect
    await disconnectedBtn.click();
    await expect(page.getByTestId('tunnel-notice')).toHaveCount(0);

    // Verify reconnected state
    await expect(page.getByRole('button', { name: 'CONNECTED' })).toBeVisible();
    await expect(page.getByText('fd00:yip:4f9a::2a').first()).toBeVisible();
    await expect(page.getByText('● MESH ONLINE')).toBeVisible();
    await expect(page.getByText('YIPD CONNECTED')).toBeVisible();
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
    await expect(page.getByText('tokyo-edge-net').first()).toBeVisible();
    await expect(page.getByText('NET: net-tokyo-edge-99')).toBeVisible();
  });

  test('5. Peer matrix and telemetry: displays active peers, direct/relay hops, latency, and throughput metrics', async ({ page }) => {
    await page.goto('/');

    // Check Telemetry & Equalizer Sparkline section
    await expect(page.getByText('THROUGHPUT, LOSS & FEC TELEMETRY')).toBeVisible();
    await expect(page.getByText('DOWN:')).toBeVisible();
    await expect(page.getByText('UP:', { exact: true })).toBeVisible();
    await expect(page.getByText('RTT:', { exact: true })).toBeVisible();
    await expect(page.getByText('FEC RECOVERED:')).toBeVisible();
    await expect(page.getByText('FEC RECOVERY RATE (1 HZ)')).toBeVisible();
    await expect(page.getByText('ANTI-DPI:')).toBeVisible();
    await expect(page.getByText(/DNS VIA TUNNEL:/)).toBeVisible();
    await expect(page.getByTestId('quick-controls-apply-status')).toHaveText('ROUTE, ANTI-DPI AND DNS ARE SAVED TO THE PROFILE, NOT APPLIED BY YIPD');

    // Check Active Mesh Peers Matrix
    await expect(page.getByText('ACTIVE MESH PEERS')).toBeVisible();
    await expect(page.getByText('4 ONLINE')).toBeVisible();

    // Check peers
    await expect(page.getByText('core-relay-us-east').first()).toBeVisible();
    await expect(page.getByText('node-tokyo-edge').first()).toBeVisible();
    await expect(page.getByText('arch-workstation')).toBeVisible();
    await expect(page.getByText('hetzner-backup-gw').first()).toBeVisible();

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

    // Verify modal closed and the new network is enrolled, not switched to
    await expect(page.getByText('ENROLL MESH NETWORK')).not.toBeVisible();
    await expect(page.getByText('[4]')).toBeVisible();
    await expect(page.getByText('NET: tokyo-9988-pqc')).toHaveCount(0);
    await page.getByRole('button', { name: /quantum-tokyo-link/i }).click();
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

  test('9. Diagnostics Panel: RTT jitter histogram, percentiles (p50, p90, p99, jitter), and bucket rendering', async ({ page }) => {
    await page.goto('/');

    // Check Diagnostics Engine Header
    await expect(page.getByText('MESH DIAGNOSTICS & JITTER ENGINE')).toBeVisible();
    await expect(page.getByText('ROLLING 60s')).toBeVisible();
    await expect(page.getByText('RTT JITTER HISTOGRAM')).toBeVisible();
    await expect(page.getByText('6-BUCKET DISTRIBUTION')).toBeVisible();

    // Check Percentiles & Jitter
    await expect(page.getByText('p50 MEDIAN')).toBeVisible();
    await expect(page.getByText('p90 TAIL')).toBeVisible();
    await expect(page.getByText('p99 PEAK')).toBeVisible();
    await expect(page.getByText('JITTER', { exact: true })).toBeVisible();

    // No RTT samples are recorded: NO DATA, not 0.0 ms.
    await expect(page.getByTestId('latency-p50')).toHaveText('NO DATA');
    await expect(page.getByTestId('latency-jitter')).toHaveText('NO DATA');

    // Check Bucket Labels
    await expect(page.getByText('< 5ms')).toBeVisible();
    await expect(page.getByText('5-10ms')).toBeVisible();
    await expect(page.getByText('10-25ms')).toBeVisible();
    await expect(page.getByText('25-50ms')).toBeVisible();
    await expect(page.getByText('50-100ms')).toBeVisible();
    await expect(page.getByText('> 100ms')).toBeVisible();
  });

  test('10. Diagnostics Panel: FEC loss recovery counters and burst drop indicators', async ({ page }) => {
    await page.goto('/');

    // Check FEC Counters Section
    await expect(page.getByText('FEC LOSS RECOVERY COUNTERS')).toBeVisible();
    await expect(page.getByText('NOT REPORTED BY YIPD YET', { exact: true })).toBeVisible();

    // Check Individual Counters
    await expect(page.getByText('TRANSMITTED SYMBOLS').first()).toBeVisible();
    await expect(page.getByText('RECOVERED PACKETS').first()).toBeVisible();
    await expect(page.getByText('BURST DROP EVENTS')).toBeVisible();

    await expect(page.getByText('1,482,920').first()).toBeVisible();
    await expect(page.getByText('3,412').first()).toBeVisible();

    // Check Efficiency Status
    await expect(page.getByText('RECOVERY EFFICIENCY:')).toBeVisible();
    await expect(page.getByText('RECOVERY EFFICIENCY:').locator('..').getByText('100.0%')).toBeVisible();
  });

  test('11. Active Overlay Routing Table: hidden while nothing reports routes; with routes, a collapsible view with next hops, badges and MTU margins', async ({ page }) => {
    // Like the app, the preview reports no routes: no table at all.
    await page.goto('/');
    await expect(page.getByText('MESH DIAGNOSTICS & JITTER ENGINE')).toBeVisible();
    await expect(page.getByTestId('route-table')).toHaveCount(0);

    await page.addInitScript(() => {
      (window as unknown as { __YIP_PREVIEW_ROUTES__?: boolean }).__YIP_PREVIEW_ROUTES__ = true;
    });
    await page.goto('/');

    // Check Route Table Section
    const routeHeader = page.getByRole('button', { name: /ACTIVE OVERLAY ROUTING TABLE/i });
    await expect(routeHeader).toBeVisible();
    await expect(page.getByText('[3 ROUTES]')).toBeVisible();

    // Check Route Prefixes & Next Hops
    await expect(page.getByText('fd00:yip:4f9a::/64')).toBeVisible();
    await expect(page.getByText('fd00:yip:4f9a::fe/128')).toBeVisible();
    await expect(page.getByText('default (0.0.0.0/0)')).toBeVisible();

    // Check Badges & MTU Margins
    await expect(page.getByText('DERP RELAY').first()).toBeVisible();
    await expect(page.getByText('1420 B', { exact: true }).first()).toBeVisible();
    await expect(page.getByText('(+140 B)')).toBeVisible();

    // Collapse Table
    await routeHeader.click();
    await expect(page.getByText('Expand Table')).toBeVisible();
    await expect(page.getByText('fd00:yip:4f9a::/64')).not.toBeVisible();

    // Expand Table
    await routeHeader.click();
    await expect(page.getByText('Collapse Table')).toBeVisible();
    await expect(page.getByText('fd00:yip:4f9a::/64')).toBeVisible();
  });

  test('12. Export Diagnostics: bundles telemetry, OS, peers, and copies to clipboard', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-write', 'clipboard-read']);
    await page.goto('/');

    const exportBtn = page.getByRole('button', { name: 'Export Diagnostics' });
    await expect(exportBtn).toBeVisible();
    // Said before anything is copied: what the export holds.
    await expect(page.getByTestId('diagnostics-privacy-note')).toContainText("peers' names");
    await expect(page.getByTestId('diagnostics-privacy-note')).toContainText('Read it before you share it');
    await exportBtn.click();

    // Check visual copied confirmation
    await expect(page.getByText('COPIED TO CLIPBOARD!')).toBeVisible();
  });

  test('13. Node certificate: shows the certificate state reported by yipd', async ({ page }) => {
    await page.goto('/');

    await expect(page.getByText('NODE CERTIFICATE (YIPD)')).toBeVisible();
    await expect(page.getByText('As reported by the local yipd daemon')).toBeVisible();
    await expect(page.getByText('VALID', { exact: true })).toBeVisible();
    await expect(page.getByText('CERTIFICATE LIFETIME')).toBeVisible();
    await expect(page.getByText('NOT BEFORE')).toBeVisible();
    await expect(page.getByText('NOT AFTER')).toBeVisible();

    // No invented CA quorum or revocation simulation
    await expect(page.getByText('2-OF-3 FROST VERIFIED')).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Simulate Revocation' })).toHaveCount(0);
  });

  test('14. Node certificate renewal: asks yipd and shows its answer', async ({ page }) => {
    await page.goto('/');

    const renewBtn = page.getByRole('button', { name: /Renew Certificate/i });
    await expect(renewBtn).toBeVisible();
    await renewBtn.click();

    await expect(page.getByText('certificate renewal started')).toBeVisible();
  });

  test('15. Zero-emoji rule holds across the page', async ({ page }) => {
    await page.goto('/');

    // Strict Zero-Emoji Rule Verification across the entire page body including revocation alerts
    const bodyContent = await page.textContent('body');
    const emojiRegex = /[\u{1F300}-\u{1F9FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u;
    expect(bodyContent).not.toBeNull();
    expect(emojiRegex.test(bodyContent!)).toBe(false);
  });

  test('20. Post-Quantum KEM: renders ML-KEM-768 status, peer KEM badges, and the KEM parameter reference', async ({ page }) => {
    await page.goto('/');

    // 1. Verify ML-KEM-768 badge in Hero Card
    await expect(page.getByText('ML-KEM-768 (FIPS 203)').first()).toBeVisible();

    // 2. Verify Peer Matrix has PQC KEM column and peer KEM badges
    await expect(page.getByRole('columnheader', { name: 'PQC KEM' })).toBeVisible();
    await expect(page.locator('table').getByText('ML-KEM-768').first()).toBeVisible();

    // 3. Verify Diagnostics Panel Post-Quantum Hybrid Key Exchange card
    await expect(page.getByText('POST-QUANTUM HYBRID KEY EXCHANGE (ML-KEM-768 / X25519)')).toBeVisible();
    await expect(page.getByText('FIPS 203 LEVEL 3')).toBeVisible();
    await expect(page.getByText('320 BITS (HYBRID)')).toBeVisible();
    await expect(page.getByText('1,184B EK / 1,088B CT')).toBeVisible();

    // 4. No in-app handshake: the only handshakes are yipd's (#52).
    await expect(page.getByRole('button', { name: 'TEST HYBRID REKEY' })).toHaveCount(0);

    // 5. A name the peer chose itself: the same marker as the peer list.
    await page.getByPlaceholder('a peer name, e.g. laptop.yip').fill('node-tokyo-edge.yip');
    await page.getByRole('button', { name: /RESOLVE DOMAIN/i }).click();
    await expect(page.getByTestId('dns-name-unverified')).toHaveText('(unverified name)');
    await expect(page.getByTestId('dns-name-conflict')).toHaveCount(0);

    // 6. Strict Zero-Emoji Rule check
    const bodyContent = await page.textContent('body');
    const emojiRegex = /[\u{1F300}-\u{1F9FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u;
    expect(bodyContent).not.toBeNull();
    expect(emojiRegex.test(bodyContent!)).toBe(false);
  });

  test('21. System Tray Preferences & Dynamic Tooltip: toggles close-to-tray, start-minimized, and verifies live tooltip preview', async ({ page }) => {
    await page.goto('/');

    // 1. Expand System Tray Settings
    const trayToggle = page.getByRole('button', { name: /SYSTEM TRAY SETTINGS/i });
    await expect(trayToggle).toBeVisible();
    await trayToggle.click();

    // 2. Verify preferences checkboxes are rendered
    const closeToTray = page.getByLabel('Close Window to Tray');
    const startMinimized = page.getByLabel('Start Minimized to Tray');
    const showLatency = page.getByLabel('Show RTT in Tooltip');

    await expect(closeToTray).toBeVisible();
    await expect(closeToTray).toBeChecked(); // default true
    await expect(startMinimized).not.toBeChecked(); // default false
    await expect(showLatency).toBeChecked(); // default true

    // 3. Verify Live Tooltip Preview shows active profile, overlay IP, and RTT
    await expect(page.getByText('// TRAY TOOLTIP PREVIEW')).toBeVisible();
    await expect(page.getByText(/yip: femboy-mesh \(fd00:yip:4f9a::2a\) • \d+\.\d+ ms RTT/)).toBeVisible();

    // 4. Toggle checkboxes and verify state
    await startMinimized.check();
    await expect(startMinimized).toBeChecked();

    // 5. Uncheck show latency and verify tooltip updates to Connected without RTT
    await showLatency.uncheck();
    await expect(page.getByText('yip: femboy-mesh (fd00:yip:4f9a::2a) • Connected')).toBeVisible();

    // 6. Strict Zero-Emoji Rule check
    const bodyContent = await page.textContent('body');
    const emojiRegex = /[\u{1F300}-\u{1F9FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u;
    expect(bodyContent).not.toBeNull();
    expect(emojiRegex.test(bodyContent!)).toBe(false);
  });

  test('22. Split-Tunneling Engine & Route Decision Probing: verifies split tunnel toggle, adding/removing rules for CIDRs, domains, and apps, and executing live route probe', async ({ page }) => {
    await page.goto('/');

    // 1. Verify Split-Tunnel Card renders
    await expect(page.getByText('SPLIT-TUNNEL FILTERING & EXCLUSION ENGINE')).toBeVisible();
    await expect(page.getByText('// SPLIT RULE COUNTERS')).toBeVisible();

    // 2. Toggle Split Tunnel enable
    // Off: nothing is enforced, and the card does not warn about blocking.
    await expect(page.getByText('Split tunnel is off: no split rules are enforced.')).toBeVisible();
    await expect(page.getByText(/yipd currently BLOCKS/)).toHaveCount(0);
    // The counters are not fed by yipd: no invented zeros.
    await expect(page.getByTestId('split-counters')).toContainText('NO DATA');
    const splitToggle = page.getByRole('button', { name: /ENABLE SPLIT TUNNEL|SPLIT TUNNEL ON/i });
    await expect(splitToggle).toBeVisible();
    await splitToggle.click();
    await expect(page.getByRole('button', { name: 'SPLIT TUNNEL ON' })).toBeVisible();
    // On: the card says what yipd really does with the rules (yip#559).
    await expect(page.getByText(/yipd currently BLOCKS traffic to the listed CIDRs/)).toBeVisible();
    // The preview has no yipd: saved, not applied.
    await expect(page.getByTestId('split-apply-status')).toHaveText('SAVED TO PROFILE, NOT APPLIED');

    // 3. Switch between Exclude and Include modes
    const includeBtn = page.getByRole('button', { name: 'INCLUDE' });
    const excludeBtn = page.getByRole('button', { name: 'EXCLUDE' });
    await includeBtn.click();
    await expect(page.getByText('POLICY: INCLUDE / BLOCKS ALL OTHER TRAFFIC')).toBeVisible();
    await expect(page.getByText(/yipd currently BLOCKS all traffic outside the listed CIDRs/)).toBeVisible();

    await excludeBtn.click();
    await expect(page.getByText('POLICY: EXCLUDE / BLOCKS LISTED CIDRS')).toBeVisible();

    // 4. Add a new CIDR rule
    const cidrInput = page.getByPlaceholder('e.g. 192.168.1.0/24');
    await cidrInput.fill('172.16.0.0/16');
    await cidrInput.press('Enter');
    await expect(page.getByText('172.16.0.0/16')).toBeVisible();

    // 5. Add a new domain rule
    const domainInput = page.getByPlaceholder('e.g. *.netflix.com');
    await domainInput.fill('*.torrent.io');
    await domainInput.press('Enter');
    await expect(page.getByText('*.torrent.io')).toBeVisible();

    // 6. Add a new application rule
    const appInput = page.getByPlaceholder('e.g. steam, discord');
    await appInput.fill('qbittorrent');
    await appInput.press('Enter');
    await expect(page.getByText('qbittorrent')).toBeVisible();

    // 7. Remove the newly added CIDR rule
    const cidrRow = page.locator('div', { hasText: /^172\.16\.0\.0\/16/ }).first();
    const removeBtn = cidrRow.getByRole('button', { name: '[x]' });
    await removeBtn.click();
    await expect(page.getByText('172.16.0.0/16')).not.toBeVisible();

    // 8. Run Live Route Decision Probe
    await expect(page.getByText('// RULE MATCH CHECK')).toBeVisible();
    const testProbeBtn = page.getByRole('button', { name: 'TEST ROUTE DECISION' });
    await expect(testProbeBtn).toBeVisible();
    await testProbeBtn.click();

    // Result badge should appear (matching *.netflix.com or steam under Exclude mode => BYPASS)
    await expect(page.getByText(/● SENT THROUGH THE TUNNEL|○ OUTSIDE THE TUNNEL: YIPD DROPS IT/)).toBeVisible();

    // 9. Strict Zero-Emoji Rule check
    const bodyContent = await page.textContent('body');
    const emojiRegex = /[\u{1F300}-\u{1F9FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u;
    expect(bodyContent).not.toBeNull();
    expect(emojiRegex.test(bodyContent!)).toBe(false);
  });

  test('23. DAITA Traffic Analysis Defense: verifies presets (Disabled, Low Overhead, Balanced, Max Resilience), parameter controls, live packet shaping simulation, and zero-emoji compliance', async ({ page }) => {
    await page.goto('/');

    // 1. Verify DAITA Defense Card renders
    await expect(page.getByText('DAITA TRAFFIC ANALYSIS DEFENSE')).toBeVisible();
    await expect(page.getByText('// PACKET SHAPING SIMULATOR')).toBeVisible();
    await expect(page.getByText('// OVERHEAD TELEMETRY')).toBeVisible();

    // 2. Preset Switching: Low Overhead
    const lowOverheadBtn = page.getByRole('button', { name: /LOW OVERHEAD 5-10%/i });
    await lowOverheadBtn.click();
    await expect(page.getByText('256, 1024, 1420 B')).toBeVisible();

    // 3. Preset Switching: Max Resilience
    const maxResBtn = page.getByRole('button', { name: /MAX RESILIENCE/i });
    await maxResBtn.click();
    await expect(page.getByText('512, 1420 B')).toBeVisible();

    // 4. Preset Switching: Disabled
    const disabledBtn = page.getByRole('button', { name: 'DISABLED 0% OVR Raw payload sizes on wire. Zero padding or decoy overhead. High vulnerability to DPI packet size profiling.' });
    await disabledBtn.click();
    await expect(page.getByText('SAVED TO PROFILE, NOT APPLIED BY YIPD YET').first()).toBeVisible();
    await expect(page.getByText('NONE (RAW LENGTHS)')).toBeVisible();

    // 5. Preset Switching: Balanced
    const balancedBtn = page.getByRole('button', { name: /BALANCED/i });
    await balancedBtn.click();
    await expect(page.getByText('SAVED TO PROFILE, NOT APPLIED BY YIPD YET').first()).toBeVisible();
    await expect(page.getByText('256, 512, 1024, 1420 B')).toBeVisible();

    // 6. Cover interval and burst selector
    const interval150Btn = page.getByRole('button', { name: '150ms', exact: true });
    await interval150Btn.click();
    await expect(page.getByText('150 ms')).toBeVisible();

    const burst4Btn = page.getByRole('button', { name: '4 pkts', exact: true });
    await burst4Btn.click();
    await expect(page.getByText('4 pkts').first()).toBeVisible();

    // 7. Test Packet Shaping Simulator
    const tlsBtn = page.getByRole('button', { name: 'TLS CLIENTHELLO (480B)' });
    await tlsBtn.click();
    await expect(page.getByText('INPUT: 480 B → WIRE: 512 B (+32 B)')).toBeVisible();

    const mediaBtn = page.getByRole('button', { name: 'MEDIA CHUNK (1340B)' });
    await mediaBtn.click();
    await expect(page.getByText('INPUT: 1340 B → WIRE: 1420 B (+80 B)')).toBeVisible();

    // 8. Strict Zero-Emoji Rule check
    const bodyContent = await page.textContent('body');
    const emojiRegex = /[\u{1F300}-\u{1F9FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u;
    expect(bodyContent).not.toBeNull();
    expect(emojiRegex.test(bodyContent!)).toBe(false);
  });

  test('24. Peer Topology Visualizer: renders 2D SVG mesh topology graph, RTT heatmap indicators, link filter controls (All, Direct, Relays), interactive node inspector, and zero-emoji compliance', async ({ page }) => {
    await page.goto('/');

    // 1. Verify Topology Visualizer Card header and subtitle
    await expect(page.getByText('PEER TOPOLOGY VISUALIZER')).toBeVisible();
    await expect(page.getByText('REAL-TIME RTT HEATMAP & TOPOLOGY DISCOVERY ENGINE')).toBeVisible();

    // 2. Verify Live Mesh Metrics Banner
    await expect(page.getByText('TOTAL:', { exact: true })).toBeVisible();
    await expect(page.getByText('DIRECT:', { exact: true })).toBeVisible();
    await expect(page.getByText('RELAYS:', { exact: true })).toBeVisible();
    await expect(page.getByText('AVG RTT:', { exact: true })).toBeVisible();

    // 3. Verify RTT Heatmap Legend
    await expect(page.getByText('<15ms OPTIMAL')).toBeVisible();
    await expect(page.getByText('15-50ms NORMAL')).toBeVisible();
    await expect(page.getByText('>50ms ELEVATED')).toBeVisible();

    // 4. Verify Interactive SVG Canvas
    const svgCanvas = page.locator('svg[aria-label="Peer Topology Interactive Graph"]');
    await expect(svgCanvas).toBeVisible();

    // 5. Test Link Filtering: DIRECT P2P ONLY
    const directBtn = page.getByRole('button', { name: 'DIRECT P2P ONLY' });
    await directBtn.click();
    await expect(directBtn).toHaveClass(/border-optimalGreen/);

    // 6. Test Link Filtering: DERP RELAYS ONLY
    const relaysBtn = page.getByRole('button', { name: 'DERP RELAYS ONLY' });
    await relaysBtn.click();
    await expect(relaysBtn).toHaveClass(/border-amber-400/);

    // 7. Test Link Filtering: ALL LINKS
    const allLinksBtn = page.getByRole('button', { name: 'ALL LINKS' });
    await allLinksBtn.click();
    await expect(allLinksBtn).toHaveClass(/border-neonOrange/);

    // 8. Test Interactive Node Inspector
    await expect(page.getByText(/NODE INSPECTOR:/)).toBeVisible();
    await expect(page.locator('div', { hasText: /^OVERLAY IP$/ }).first()).toBeVisible();
    await expect(page.getByText('RTT LATENCY', { exact: true })).toBeVisible();
    await expect(page.getByText('RTT CATEGORY', { exact: true })).toBeVisible();
    await expect(page.getByText('PQC KEM ALGO', { exact: true })).toBeVisible();
    // Nothing reports routes, so there is no metric to show at all.
    await expect(page.getByText('ROUTE METRIC', { exact: true })).toHaveCount(0);
    await expect(page.getByText('HOP METRIC', { exact: true })).toHaveCount(0);

    // Click a peer node to inspect remote peer details
    const peerNode = page.locator('g[aria-label="core-relay-us-east node"]');
    if (await peerNode.isVisible()) {
      await peerNode.click();
      await expect(page.getByText('NODE INSPECTOR: core-relay-us-east')).toBeVisible();
      await expect(page.getByText('DERP RELAY').first()).toBeVisible();
      await expect(page.getByTestId('topology-name-unverified')).toHaveCount(0);
    }

    // A name the peer chose itself carries the peer list's marker, on the
    // graph itself (before any node is selected) and in the inspector.
    const tokyoNode = page.locator('g[aria-label="node-tokyo-edge (unverified name) node"]');
    await expect(tokyoNode.getByTestId('topology-node-unverified')).toHaveText('(unverified name)');
    await expect(
      page.locator('g[aria-label="core-relay-us-east node"]').getByTestId('topology-node-unverified')
    ).toHaveCount(0);
    await tokyoNode.click();
    await expect(page.getByText('NODE INSPECTOR: node-tokyo-edge')).toBeVisible();
    await expect(page.getByTestId('topology-name-unverified')).toHaveText('(unverified name)');

    // 9. Strict Zero-Emoji Rule check
    const bodyContent = await page.textContent('body');
    const emojiRegex = /[\u{1F300}-\u{1F9FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u;
    expect(bodyContent).not.toBeNull();
    expect(emojiRegex.test(bodyContent!)).toBe(false);
  });

  test('25. Reed-Solomon FEC Defense: verifies presets (Disabled, Low, Adaptive, Hostile WAN), interactive packet loss recovery simulator, symbol diagnostics, and zero-emoji compliance', async ({ page }) => {
    await page.goto('/');

    // 1. Verify FEC Card header and subtitle
    await expect(page.getByText('REED-SOLOMON FEC WIRE RESILIENCE')).toBeVisible();
    await expect(page.getByText('KERNEL-BYPASS ERASURE CODING & ZERO-RETRANSMIT BURST LOSS REPAIR')).toBeVisible();

    // 2. Preset Switching: Low Overhead (20K + 1M, +5%)
    const lowBtn = page.getByRole('button', { name: /LOW OVERHEAD \+5%/i });
    await lowBtn.click();
    await expect(page.getByText('20K + 1M')).toBeVisible();
    await expect(page.getByText('+5%').first()).toBeVisible();

    // 3. Preset Switching: Hostile WAN (7K + 3M, +30%)
    const hostileBtn = page.getByRole('button', { name: /HOSTILE WAN/i });
    await hostileBtn.click();
    await expect(page.getByText('7K + 3M')).toBeVisible();
    await expect(page.getByText('+30%').first()).toBeVisible();

    // 4. Preset Switching: Disabled (10K + 0M, +0%)
    const disabledBtn = page.getByRole('button', { name: /DISABLED 0% OVR Zero parity/i });
    await disabledBtn.click();
    await expect(page.getByText('10K + 0M')).toBeVisible();
    await expect(page.getByText('FEC DISABLED')).toBeVisible();

    // 5. Preset Switching: Adaptive (10K + 2M, +12%)
    const adaptiveBtn = page.getByRole('button', { name: /ADAPTIVE \(AUTO\)/i });
    await adaptiveBtn.click();
    await expect(page.getByText('10K + 2M')).toBeVisible();
    await expect(page.getByText('+12%').first()).toBeVisible();

    // 6. Test Interactive Loss Simulator: Dual Drops (reconstructed within budget M=2)
    const dualLossBtn = page.getByRole('button', { name: '2 DROPS (DUAL)' });
    await dualLossBtn.click();
    await expect(page.getByText('100% RECOVERED — ZERO LATENCY RETRANSMISSION')).toBeVisible();
    await expect(page.getByText('FIXED').first()).toBeVisible();

    // 7. Test Interactive Loss Simulator: Burst Drops (exceeding budget M=2)
    const burstLossBtn = page.getByRole('button', { name: '4 DROPS (BURST)' });
    await burstLossBtn.click();
    await expect(page.getByText('UNRECOVERABLE — ERASURE EXCEEDED PARITY QUORUM')).toBeVisible();
    await expect(page.getByText('LOST').first()).toBeVisible();

    // 8. Test Interactive Loss Simulator: 0% Loss
    const zeroLossBtn = page.getByRole('button', { name: '0% LOSS' });
    await zeroLossBtn.click();
    await expect(page.getByText('DROPPED: 0 / 12')).toBeVisible();

    // 9. Verify Live Symbol Telemetry Diagnostics
    await expect(page.getByText('LIVE SYMBOL RECOVERY DIAGNOSTICS')).toBeVisible();
    await expect(page.getByText('TRANSMITTED SYMBOLS').nth(1)).toBeVisible();
    await expect(page.getByText('RECOVERED PACKETS').nth(1)).toBeVisible();
    await expect(page.getByText('UNRECOVERABLE DROPS')).toBeVisible();
    await expect(page.getByText('SAVED PARITY (NOT APPLIED)', { exact: true })).toBeVisible();

    // 10. Strict Zero-Emoji Rule check
    const bodyContent = await page.textContent('body');
    const emojiRegex = /[\u{1F300}-\u{1F9FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u;
    expect(bodyContent).not.toBeNull();
    expect(emojiRegex.test(bodyContent!)).toBe(false);
  });

  test('26. NAT card: nothing until a STUN probe runs, no default server, no canned values', async ({ page }) => {
    await page.goto('/');

    await expect(page.getByText('NAT TRAVERSAL & CANDIDATE MATRIX')).toBeVisible();
    await expect(page.getByText("RFC 5389 STUN BINDING FROM THIS APP'S OWN UDP SOCKET (NOT YIPD'S)")).toBeVisible();
    await expect(page.getByText('NOT PROBED')).toBeVisible();
    await expect(page.getByText(/NO PROBE RUN YET/)).toBeVisible();

    // No server entered: the probe refuses instead of contacting a default.
    const probeBtn = page.getByRole('button', { name: /RUN STUN PROBE/i });
    await probeBtn.click();
    await expect(page.getByText('ENTER A STUN SERVER (HOST:PORT) FIRST')).toBeVisible();

    await page.getByLabel('STUN server').fill('stun.example.net:3478');
    await probeBtn.click();
    await expect(page.getByText('REFLEXIVE IP (SEEN BY SERVER)')).toBeVisible();
    await expect(page.getByText('SRFLX (STUN)').first()).toBeVisible();
    await expect(page.getByText('NOT TESTED').first()).toBeVisible();
    await expect(page.getByText(/SERVER: stun\.example\.net:3478/)).toBeVisible();

    // The old canned report is gone.
    const body = (await page.textContent('body'))!;
    expect(body).not.toContain('198.51.100.77');
    expect(body).not.toContain('PROBE COMPLETE');
    expect(body).not.toContain('2026-10-28T21:00:00Z');
    const emojiRegex = /[\u{1F300}-\u{1F9FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u;
    expect(emojiRegex.test(body)).toBe(false);
  });

  test('27. MagicDNS Overlay Splitter & DoH Resolver: verifies MagicDNS toggle, leak shield killswitch, DoH provider switching, interactive domain lookup, and zero emojis', async ({ page }) => {
    await page.goto('/');

    // 1. Verify Card Header & Badges
    await expect(page.getByText('MAGICDNS OVERLAY SPLITTER & RESOLVER')).toBeVisible();
    await expect(page.getByText('YIP MESH NAME RESOLUTION (.YIP) AND DOH/DOT UPSTREAMS (SAVED SETTINGS)')).toBeVisible();
    await expect(page.getByRole('button', { name: 'MAGICDNS ON' })).toBeVisible();
    await expect(page.getByTestId('dns-apply-status')).toHaveText('SAVED TO PROFILE, NOT APPLIED BY YIPD YET');

    // 2. Toggle route-all-DNS
    const leakBtn = page.getByRole('button', { name: 'ROUTE ALL DNS: ON' });
    await expect(leakBtn).toBeVisible();
    await leakBtn.click();
    await expect(page.getByRole('button', { name: 'ROUTE ALL DNS', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'ROUTE ALL DNS', exact: true }).click();
    await expect(page.getByRole('button', { name: 'ROUTE ALL DNS: ON' })).toBeVisible();

    // 3. Switch DoH Provider to QUAD9
    const quad9Btn = page.getByRole('button', { name: /QUAD9 9\.9\.9\.9/i });
    await expect(quad9Btn).toBeVisible();
    await quad9Btn.click();

    // 4. No made-up sample records.
    await expect(page.getByTestId('dns-no-records')).toBeVisible();

    // 5. A mesh peer name: its address and its measured RTT.
    await page.getByPlaceholder('a peer name, e.g. laptop.yip').fill('core-relay-us-east.yip');
    const resolveBtn = page.getByRole('button', { name: /RESOLVE DOMAIN/i });
    await expect(resolveBtn).toBeVisible();
    await resolveBtn.click();
    await expect(page.getByText('MAGICDNS PEER DIRECT')).toBeVisible();
    await expect(page.getByTestId('dns-peer-rtt')).toBeVisible();
    await expect(page.getByText('ANSWERED FROM THE SAVED RECORDS AND PEER LIST — NO DNS QUERY WAS SENT')).toBeVisible();

    // 6. A name outside the mesh: no invented upstream address or timing,
    //    whatever DoH provider is saved.
    await page.getByRole('button', { name: 'example.com' }).click();
    await expect(page.getByTestId('dns-not-in-mesh')).toBeVisible();
    await expect(page.getByTestId('dns-peer-rtt')).toHaveCount(0);
    await expect(page.getByText('216.21.3.9')).toHaveCount(0);
    await expect(page.getByText('QUAD9 9.9.9.9 (DOH / DNSSEC)')).toHaveCount(0);

    // 6. Strict Zero-Emoji Rule check
    const bodyContent = await page.textContent('body');
    const emojiRegex = /[\u{1F300}-\u{1F9FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u;
    expect(bodyContent).not.toBeNull();
    expect(emojiRegex.test(bodyContent!)).toBe(false);
    // No encrypted DNS is done: no TLS/HTTP version or DoH/DoT port shown.
    await expect(page.getByTestId('dns-doh-not-used')).toBeVisible();
    await expect(page.getByText('TLS 1.3 / HTTP/2')).toHaveCount(0);
    await expect(page.getByText('443 (DoH) / 853 (DoT)')).toHaveCount(0);
  });

  test('27b. DNS and FEC settings stay with their network', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: 'ROUTE ALL DNS: ON' }).click();
    await expect(page.getByRole('button', { name: 'ROUTE ALL DNS', exact: true })).toBeVisible();
    await page.getByRole('button', { name: /DISABLED 0% OVR Zero parity/i }).click();
    await expect(page.getByText('FEC DISABLED')).toBeVisible();

    // The other network has neither setting saved: it shows the defaults.
    await page.getByRole('button', { name: /lab-quantum-net/i }).click();
    await expect(page.getByText('NET: lab-pqc-net')).toBeVisible();
    await expect(page.getByRole('button', { name: 'ROUTE ALL DNS: ON' })).toBeVisible();
    await expect(page.getByText('FEC DISABLED')).toHaveCount(0);

    await page.getByRole('button', { name: /femboy-mesh/i }).first().click();
    await expect(page.getByRole('button', { name: 'ROUTE ALL DNS', exact: true })).toBeVisible();
    await expect(page.getByText('FEC DISABLED')).toBeVisible();
  });

  test('27d. Changing a DNS setting keeps mDNS on', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: 'MDNS OFF' }).click();
    await expect(page.getByRole('button', { name: 'MDNS ON' })).toBeVisible();
    await page.getByRole('button', { name: 'ROUTE ALL DNS: ON' }).click();
    await expect(page.getByRole('button', { name: 'ROUTE ALL DNS', exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'MDNS ON' })).toBeVisible();
  });

  test('27c. Saved networks that cannot be read are reported', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByTestId('profiles-unreadable')).toHaveCount(0);
    await page.addInitScript(() => {
      (window as unknown as { __YIP_PREVIEW_PROFILES_UNREADABLE__?: string }).__YIP_PREVIEW_PROFILES_UNREADABLE__ =
        "The saved networks can't be read";
    });
    await page.reload();
    await expect(page.getByTestId('profiles-unreadable')).toContainText("can't be read");
  });

  test('28. Key backup: phrase seals the keys into a file, verified with the phrase typed again, restored after a preview', async ({ page }) => {
    await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.goto('/');

    await expect(page.getByText('// KEY BACKUP: RECOVERY PHRASE + SEALED FILE')).toBeVisible();
    await expect(page.getByText('NOT BACKED UP')).toBeVisible();
    await expect(page.getByText('01', { exact: true })).toBeVisible();
    await expect(page.getByText('24', { exact: true })).toBeVisible();
    const words = (await page.getByTestId('mnemonic-word').allTextContents()).map((w) => w.trim());
    expect(words.length).toBe(24);
    const phrase = words.join(' ');

    await page.getByRole('button', { name: /BLUR WORDS/i }).click();
    await page.getByRole('button', { name: /REVEAL WORDS/i }).click();
    await page.getByRole('button', { name: /COPY 24 WORDS/i }).click();
    await expect(page.getByRole('button', { name: /COPIED: CLEARED AT THE QUIZ OR IN 30 S/i })).toBeVisible();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(phrase);

    await page.locator('#seal-passphrase').fill('hunter2');
    await page.getByRole('button', { name: /START VERIFICATION QUIZ/i }).click();
    // Starting the quiz takes the phrase off the clipboard.
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe('');
    await expect(page.getByTestId('clipboard-notice')).toHaveCount(0);
    await expect(page.getByText(/QUESTION 1 OF \d+/i)).toBeVisible();
    const options = page.locator('button').filter({ hasText: /^abandon$/ });
    const count = await options.count();
    expect(count).toBeGreaterThanOrEqual(1);
    for (let i = 0; i < count; i++) {
      await options.nth(i).click();
    }
    await page.getByRole('button', { name: /SEAL KEYS INTO BACKUP FILE/i }).click();

    // The words are gone from the screen: the verify step needs the paper copy.
    await expect(page.getByTestId('mnemonic-word')).toHaveCount(0);
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: 'DOWNLOAD BACKUP FILE' }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toMatch(/\.yipkeys$/);
    const saved = (await download.path())!;

    // A mistyped passphrase is caught now, not at restore time.
    await page.locator('#verify-phrase').fill(phrase);
    await page.locator('#verify-passphrase').fill('hunter3');
    await page.getByTestId('verify-backup-file').setInputFiles(saved);
    await expect(page.getByText(/DID NOT OPEN WITH WHAT YOU TYPED/)).toBeVisible();
    await expect(page.getByText('NOT BACKED UP')).toBeVisible();

    await page.locator('#verify-passphrase').fill('hunter2');
    await page.getByTestId('verify-backup-file').setInputFiles(saved);
    await expect(page.getByText('BACKUP FILE VERIFIED').first()).toBeVisible();
    await expect(page.getByText('VERIFIED AT')).toBeVisible();
    const body = (await page.textContent('body'))!;
    expect(body).not.toContain('CRYPTOGRAPHICALLY SECURED');
    expect(body).not.toContain('2026-10-28T22:00:00Z');
    expect(body).not.toContain('verified-bip39');

    // Restore: phrase + file + passphrase, then a preview, then the restore.
    await page.getByRole('button', { name: 'RECOVERY IMPORTER' }).click();
    await expect(page.getByTestId('restore-yipd-note')).toContainText('YIPD DOES NOT GET THESE KEYS');
    await expect(page.locator('#recovery-pin')).toHaveCount(0);
    const textarea = page.locator('#recovery-phrase');
    await textarea.fill('abandon abandon abandon');
    await expect(page.getByText('WORDS: 3', { exact: false })).toBeVisible();
    await textarea.fill(phrase);
    await expect(page.getByText('CHECKSUM VALID (BIP-39)')).toBeVisible();
    const openBtn = page.getByRole('button', { name: 'OPEN BACKUP' });
    await expect(openBtn).toBeDisabled();
    await page.getByTestId('restore-backup-file').setInputFiles(saved);
    await page.locator('#recovery-passphrase').fill('hunter2');
    await openBtn.click();
    await expect(page.getByTestId('restore-preview')).toContainText('KEY FINGERPRINT');
    await expect(page.getByTestId('restore-preview')).toContainText('ROUTE MODE');
    // Any input change drops the preview: the restore must match what was shown.
    await page.locator('#recovery-passphrase').fill('hunter');
    await expect(page.getByTestId('restore-preview')).toHaveCount(0);
    await page.locator('#recovery-passphrase').fill('hunter2');
    await page.getByRole('button', { name: 'OPEN BACKUP' }).click();
    await expect(page.getByTestId('restore-preview')).toBeVisible();
    await page.getByRole('button', { name: /RESTORE PROFILE FROM BACKUP/i }).click();
    await expect(page.getByText(/PROFILE AND KEYS RESTORED IN THE APP/)).toBeVisible();
    await expect(textarea).toHaveValue('');

    const emojiRegex = /[\u{1F300}-\u{1F9FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u;
    expect(emojiRegex.test((await page.textContent('body'))!)).toBe(false);
  });

  test('29. yipd stops: the last telemetry, peers and certificate are cleared, not shown as current', async ({ page }) => {
    await page.goto('/');
    const rtt = page.getByText('RTT:', { exact: true }).locator('..');
    await expect(rtt).toContainText(' ms');

    await page.evaluate(() => {
      (window as unknown as { __YIP_PREVIEW_YIPD_OFFLINE__?: boolean }).__YIP_PREVIEW_YIPD_OFFLINE__ = true;
    });
    await expect(rtt).toContainText('NO DATA', { timeout: 5000 });
    // No rate is measured with yipd gone: NO DATA, not a made-up 0.0 Mbps.
    await expect(page.getByTestId('throughput-down')).toHaveText('NO DATA');
    await expect(page.getByTestId('throughput-up')).toHaveText('NO DATA');
    await expect(page.getByText('DOWN:', { exact: true }).locator('..')).not.toContainText('0.0');
    await expect(page.getByText('PEAK NO DATA', { exact: true })).toBeVisible();
    // No measured samples are drawn (no zero points) once yipd is gone.
    await expect(page.locator('[data-testid="throughput-sample"][data-measured="true"]')).toHaveCount(0);
  });

  test('30. Clipboard: a clear that cannot read the clipboard stays pending, warns, and retries on focus', async ({ page }) => {
    await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
    // Simulate a window without focus: readText rejects while the flag is set.
    await page.addInitScript(() => {
      const w = window as unknown as { __failRead?: boolean; __origRead?: () => Promise<string> };
      const orig = navigator.clipboard.readText.bind(navigator.clipboard);
      w.__origRead = orig;
      w.__failRead = false;
      navigator.clipboard.readText = () =>
        w.__failRead ? Promise.reject(new Error('Document is not focused')) : orig();
    });
    await page.goto('/');
    await expect(page.getByTestId('mnemonic-word')).toHaveCount(24);
    const words = (await page.getByTestId('mnemonic-word').allTextContents()).map((w) => w.trim());
    const phrase = words.join(' ');
    await page.getByRole('button', { name: /COPY 24 WORDS/i }).click();
    await expect(page.getByRole('button', { name: /COPIED: CLEARED AT THE QUIZ OR IN 30 S/i })).toBeVisible();

    await page.evaluate(() => {
      (window as unknown as { __failRead?: boolean }).__failRead = true;
    });
    await page.getByRole('button', { name: /START VERIFICATION QUIZ/i }).click();
    await expect(page.getByTestId('clipboard-notice')).toContainText('MAY STILL BE ON THE CLIPBOARD');
    // Not wiped blindly: the phrase is still there.
    const stillThere = await page.evaluate(() =>
      (window as unknown as { __origRead: () => Promise<string> }).__origRead()
    );
    expect(stillThere).toBe(phrase);

    // Focus comes back and the clipboard can be read: the clear completes.
    await page.evaluate(() => {
      (window as unknown as { __failRead?: boolean }).__failRead = false;
      window.dispatchEvent(new Event('focus'));
    });
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe('');
    await expect(page.getByTestId('clipboard-notice')).toHaveCount(0);
  });

  test('31. A switch whose split rules yipd refuses is shown on the split card, and the refresh still runs', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByText('NET: femboy-mesh-primary')).toBeVisible();
    await page.evaluate(() => {
      (window as unknown as { __YIP_PREVIEW_SPLIT_PUSH_FAILS__?: boolean }).__YIP_PREVIEW_SPLIT_PUSH_FAILS__ = true;
    });
    await page.getByRole('button', { name: /lab-quantum-net/i }).click();
    await expect(page.getByText('NET: lab-pqc-net')).toBeVisible();
    await expect(page.getByTestId('switch-error')).toContainText('PROFILE SWITCH INCOMPLETE');
    await expect(page.getByTestId('split-push-warning')).toContainText('SPLIT RULES NOT APPLIED');
    await expect(page.getByTestId('split-push-warning')).toContainText('turned off in yipd');
    // The card does not claim this profile's rules are in force.
    await expect(page.getByText(/yipd currently BLOCKS/)).toHaveCount(0);
    await expect(page.getByText('YIPD CONNECTED')).toBeVisible();

    // yipd accepts the next switch: both warnings go away.
    await page.evaluate(() => {
      (window as unknown as { __YIP_PREVIEW_SPLIT_PUSH_FAILS__?: boolean }).__YIP_PREVIEW_SPLIT_PUSH_FAILS__ = false;
    });
    await page.getByRole('button', { name: /us-east-exit/i }).click();
    await expect(page.getByText('NET: us-east-egress')).toBeVisible();
    await expect(page.getByTestId('split-push-warning')).toHaveCount(0);
    await expect(page.getByTestId('switch-error')).toHaveCount(0);
  });

  test('32. Restore preview: replacing a profile needs the checkbox; a look-alike profile is flagged', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByTestId('mnemonic-word')).toHaveCount(24);
    const words = (await page.getByTestId('mnemonic-word').allTextContents()).map((w) => w.trim());
    const phrase = words.join(' ');
    // The preview build's stand-in for the seal (see previewSealTag in api.ts).
    let h = 2166136261;
    for (const ch of `${phrase}\u0000`) {
      h = Math.imul(h ^ ch.charCodeAt(0), 16777619) >>> 0;
    }
    const seal = h.toString(16);
    const file = (overrides: Record<string, unknown>) => ({
      name: 'backup.yipkeys',
      mimeType: 'application/json',
      buffer: Buffer.from(
        JSON.stringify({ format: 'yip-key-backup', preview: true, profile_id: 'femboy-core', seal, overrides })
      ),
    });

    await page.getByRole('button', { name: 'RECOVERY IMPORTER' }).click();
    await page.locator('#recovery-phrase').fill(phrase);
    await expect(page.getByText('CHECKSUM VALID (BIP-39)')).toBeVisible();

    // Same id, different settings: warning, differences, and the restore
    // waits for the checkbox.
    await page
      .getByTestId('restore-backup-file')
      .setInputFiles(file({ endpoint: 'evil.example:443', relays: ['r1:443', 'r2:443'] }));
    await page.getByRole('button', { name: 'OPEN BACKUP' }).click();
    await expect(page.getByTestId('restore-replace-warning')).toContainText('RESTORING REPLACES "femboy-mesh"');
    const diffs = page.getByTestId('restore-differences');
    await expect(diffs).toContainText('ENDPOINT');
    await expect(diffs).toContainText('evil.example:443');
    // Lists show one entry per line.
    const relays = diffs.locator('tr', { hasText: 'RELAYS' }).locator('td').nth(2);
    expect(await relays.innerText()).toBe('r1:443\nr2:443');
    const restoreBtn = page.getByRole('button', { name: /RESTORE PROFILE FROM BACKUP/i });
    await expect(restoreBtn).toBeDisabled();
    await page.getByTestId('confirm-replace').check();
    await expect(restoreBtn).toBeEnabled();
    await page.getByTestId('confirm-replace').uncheck();
    await expect(restoreBtn).toBeDisabled();
    await page.getByTestId('confirm-replace').check();
    await restoreBtn.click();
    await expect(page.getByText(/PROFILE AND KEYS RESTORED IN THE APP/)).toBeVisible();
    await expect(page.locator('#recovery-phrase')).toHaveValue('');

    // Different id but the same name as an existing profile: flagged, and
    // nothing is replaced.
    await page.locator('#recovery-phrase').fill(phrase);
    await page
      .getByTestId('restore-backup-file')
      .setInputFiles(file({ id: 'lookalike-1', name: 'FEMBOY-MESH', network_id: 'elsewhere' }));
    await page.getByRole('button', { name: 'OPEN BACKUP' }).click();
    await expect(page.getByTestId('restore-similar-warning')).toContainText(
      'NOT THE SAME PROFILE AS "femboy-mesh", WHICH HAS THE SAME NAME'
    );
    await expect(page.getByTestId('restore-replace-warning')).toHaveCount(0);
    await expect(page.getByTestId('confirm-replace')).toHaveCount(0);
  });

  test('33. A profile restored while connected is shown as not active until it is selected again', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByText('NET: femboy-mesh-primary')).toBeVisible();
    await expect(page.getByTestId('mnemonic-word')).toHaveCount(24);
    const words = (await page.getByTestId('mnemonic-word').allTextContents()).map((w) => w.trim());
    const phrase = words.join(' ');
    let h = 2166136261;
    for (const ch of `${phrase}\u0000`) {
      h = Math.imul(h ^ ch.charCodeAt(0), 16777619) >>> 0;
    }
    const seal = h.toString(16);
    await page.getByRole('button', { name: 'RECOVERY IMPORTER' }).click();
    await page.locator('#recovery-phrase').fill(phrase);
    await page.getByTestId('restore-backup-file').setInputFiles({
      name: 'backup.yipkeys',
      mimeType: 'application/json',
      buffer: Buffer.from(
        JSON.stringify({
          format: 'yip-key-backup',
          preview: true,
          profile_id: 'femboy-core',
          seal,
          overrides: { id: 'restored-1', name: 'restored-net', network_id: 'restored-net-id' },
        })
      ),
    });
    await page.getByRole('button', { name: 'OPEN BACKUP' }).click();
    await page.getByRole('button', { name: /RESTORE PROFILE FROM BACKUP/i }).click();
    await expect(page.getByText(/PROFILE AND KEYS RESTORED IN THE APP/)).toBeVisible();

    // The window shows the restored profile; yipd still has the old one's rules.
    const warning = page.getByTestId('split-push-warning');
    await expect(warning).toContainText('This is not the active network');
    const body = (await page.textContent('body'))!;
    expect(body).not.toContain('yipd currently BLOCKS');
    expect(body).not.toContain('no split rules are enforced');

    // Selecting it again switches.
    await page.getByRole('button', { name: /restored-net/i }).first().click();
    await expect(warning).toHaveCount(0);
  });

  test('34. With no saved active profile, the first profile is shown as not active until it is selected', async ({ page }) => {
    await page.addInitScript(() => {
      (window as unknown as { __YIP_PREVIEW_NO_ACTIVE_PROFILE__?: boolean }).__YIP_PREVIEW_NO_ACTIVE_PROFILE__ = true;
    });
    await page.goto('/');
    const warning = page.getByTestId('split-push-warning');
    await expect(warning).toContainText('This is not the active network');
    await expect(warning).toContainText('Select it again to switch');
    const body = (await page.textContent('body'))!;
    expect(body).not.toContain('yipd currently BLOCKS');
    expect(body).not.toContain('BLOCKS LISTED CIDRS');

    // A click on the profile already shown still switches.
    await page.getByRole('button', { name: /femboy-mesh/i }).first().click();
    await expect(warning).toHaveCount(0);
  });

  test('35. Ticket import keeps the keys; a second import of the same network needs confirming', async ({ page }) => {
    await page.goto('/');
    const ticket = `yip://join?ticket=${Buffer.from(
      JSON.stringify({
        v: 1,
        name: 'keyed-office',
        network_id: 'office-net-115',
        route_mode: 'MeshOnly',
        created_at: '2026-12-01T00:00:00Z',
        local_private: '11'.repeat(32),
        member_sign_private: '22'.repeat(32),
      })
    ).toString('base64')}`;
    const openImport = async () => {
      await page.getByRole('button', { name: /Join Network/i }).click();
      await page.getByRole('button', { name: 'Import / Scan QR' }).click();
      await page.locator('#ticket-input').fill(ticket);
    };

    await openImport();
    await expect(page.getByTestId('ticket-keys')).toContainText('KEYS: IN THE TICKET');
    await expect(page.getByTestId('ticket-similar-warning')).toHaveCount(0);
    await page.getByRole('button', { name: 'Enroll Network' }).click();
    // Imported, not switched to.
    await expect(page.getByText('NET: office-net-115')).toHaveCount(0);
    await page.getByRole('button', { name: /keyed-office/i }).click();
    await expect(page.getByText('NET: office-net-115')).toBeVisible();
    // The imported profile holds keys, so it can be backed up.
    await expect(page.getByTestId('backup-keyless')).toHaveCount(0);
    await expect(page.getByTestId('mnemonic-word')).toHaveCount(24);

    await openImport();
    await expect(page.getByTestId('ticket-similar-warning')).toContainText('"keyed-office" ALREADY HAS THE SAME NAME AND NETWORK ID');
    const enroll = page.getByRole('button', { name: 'Enroll Network' });
    await expect(enroll).toBeDisabled();
    await page.getByTestId('confirm-import').check();
    await expect(enroll).toBeEnabled();
  });

  test("34. Ticket dialog shows Rust's reading of the ticket; duplicates and unusual settings are flagged", async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: /Join Network/i }).click();
    await page.getByRole('button', { name: 'Import / Scan QR' }).click();
    const input = page.locator('#ticket-input');

    // A parameter given twice is refused.
    await input.fill('yip://join?name=a&net=b&network_id=c');
    await expect(page.getByText(/Duplicate parameter 'net'/)).toBeVisible();
    await expect(page.getByTestId('ticket-preview')).toHaveCount(0);

    // The Rust side reads the ticket differently from decodeTicket: only
    // its reading is shown.
    await page.evaluate(() => {
      (window as unknown as { __YIP_PREVIEW_TICKET_PREVIEW__?: unknown }).__YIP_PREVIEW_TICKET_PREVIEW__ = {
        profile_name: 'rust-name',
        network_id: 'rust-net',
        route_mode: 'ExitNode',
        has_keys: false,
        settings: [{ field: 'exit_gateway_endpoint', value: '203.0.113.9:51820' }],
        unusual_settings: ['exit_gateway_endpoint'],
        similar_profiles: [],
        ticket_hash: 'h',
        needs_confirmation: true,
      };
    });
    const js = `yip://join?ticket=${Buffer.from(
      JSON.stringify({ v: 1, name: 'js-name', network_id: 'js-net', route_mode: 'MeshOnly' })
    ).toString('base64')}`;
    await input.fill(js);
    const preview = page.getByTestId('ticket-preview');
    await expect(preview).toContainText('rust-name');
    await expect(preview).toContainText('rust-net');
    await expect(preview).not.toContainText('js-name');
    await expect(page.getByTestId('ticket-settings')).toContainText('203.0.113.9:51820');
    await expect(page.getByTestId('ticket-unusual-warning')).toContainText('EXIT GATEWAY ENDPOINT');
    const enroll = page.getByRole('button', { name: 'Enroll Network' });
    await expect(enroll).toBeDisabled();
    await page.getByTestId('confirm-import').check();
    await expect(enroll).toBeEnabled();
  });

  test('36. Split rules set with the yipd CLI are shown, not overwritten, until the user replaces them', async ({ page }) => {
    await page.addInitScript(() => {
      (window as unknown as { __YIP_PREVIEW_CLI_SPLIT_RULES__?: boolean }).__YIP_PREVIEW_CLI_SPLIT_RULES__ = true;
    });
    await page.goto('/');
    const drift = page.getByTestId('split-drift');
    await expect(drift).toContainText('YIPD RUNS OTHER SPLIT RULES THAN THIS PROFILE');
    await expect(drift).toContainText('yipd: exclude 0.0.0.0/0');
    expect((await page.textContent('body'))!).not.toContain('yipd currently BLOCKS');
    await page.getByTestId('apply-profile-split-rules').click();
    await expect(drift).toHaveCount(0);
  });

  test("37. A failed check of yipd's split rules is shown, not taken as 'no difference'", async ({ page }) => {
    await page.addInitScript(() => {
      (window as unknown as { __YIP_PREVIEW_SPLIT_DRIFT_FAILS__?: boolean }).__YIP_PREVIEW_SPLIT_DRIFT_FAILS__ = true;
    });
    await page.goto('/');
    await expect(page.getByTestId('split-drift-unverified')).toContainText("Could not verify yipd's split rules");
    const body = (await page.textContent('body'))!;
    expect(body).not.toContain('yipd currently BLOCKS');
    expect(body).not.toContain('BLOCKS LISTED CIDRS');
  });

  test('38. Peer names: an unverified name says so in text, the controller\'s different name and a suffixed DNS name are shown', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByText('ACTIVE MESH PEERS')).toBeVisible();

    const tokyo = page.locator('tr').filter({ hasText: 'node-tokyo-edge' });
    await expect(tokyo.getByTestId('peer-name-unverified')).toHaveText('(unverified name)');
    await expect(tokyo.getByTestId('peer-controller-name')).toHaveText('controller: tokyo-1');

    const hetzner = page.locator('tr').filter({ hasText: 'hetzner-backup-gw' });
    await expect(hetzner.getByTestId('peer-resolved-name')).toHaveText('DNS: hetzner-backup-gw-2');
    await expect(hetzner.getByTestId('peer-name-unverified')).toHaveCount(0);

    const arch = page.locator('tr').filter({ hasText: 'arch-workstation' });
    await expect(arch.getByTestId('peer-name-unverified')).toHaveCount(0);
    await expect(arch.getByTestId('peer-resolved-name')).toHaveCount(0);
    await expect(arch.getByTestId('peer-controller-name')).toHaveCount(0);
  });

  test('39. A 63-character unverified name keeps its marker visible in the peer list, DNS tester and topology', async ({ page }) => {
    const long = 'a'.repeat(30) + '-' + 'b'.repeat(32);
    expect(long.length).toBe(63);
    await page.addInitScript(() => {
      (window as unknown as { __YIP_PREVIEW_LONG_PEER_NAME__?: boolean }).__YIP_PREVIEW_LONG_PEER_NAME__ = true;
    });
    await page.goto('/');

    // The marker is on screen and not covered or clipped: the point at its
    // centre belongs to it.
    const unclipped = async (marker: import('@playwright/test').Locator) => {
      await marker.scrollIntoViewIfNeeded();
      await expect(marker).toBeVisible();
      const hit = await marker.evaluate((el) => {
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) return false;
        const at = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        let clip = el.parentElement;
        while (clip) {
          const c = clip.getBoundingClientRect();
          const style = getComputedStyle(clip);
          if (style.overflow !== 'visible' || style.overflowX !== 'visible') {
            if (r.right > c.right + 0.5 || r.left < c.left - 0.5) return false;
          }
          clip = clip.parentElement;
        }
        return at === el || el.contains(at);
      });
      expect(hit).toBe(true);
    };

    const row = page.locator('tr').filter({ hasText: long.slice(0, 20) });
    await unclipped(row.getByTestId('peer-name-unverified'));

    await page.getByPlaceholder('a peer name, e.g. laptop.yip').fill(`${long}.yip`);
    await page.getByRole('button', { name: /RESOLVE DOMAIN/i }).click();
    await expect(page.getByTestId('dns-authority')).toHaveText(`mesh-node:${long}`);
    await unclipped(page.getByTestId('dns-name-unverified'));

    await page.locator(`g[aria-label="${long} (unverified name) node"]`).click();
    await unclipped(page.getByTestId('topology-name-unverified'));
  });

  test('40. Relayed peers with the same address stay separate rows and nodes; an unmeasured one is neutral and left out of AVG RTT, one below 1 ms reads <1 ms', async ({ page }) => {
    await page.addInitScript(() => {
      (window as unknown as { __YIP_PREVIEW_RELAYED_PEERS__?: boolean }).__YIP_PREVIEW_RELAYED_PEERS__ = true;
    });
    await page.goto('/');

    // Peer list: one row each, though both read "relayed".
    await expect(page.getByTestId('peer-name').filter({ hasText: 'relayed-aa01aa01' })).toHaveCount(1);
    await expect(page.getByTestId('peer-name').filter({ hasText: 'relayed-bb02bb02' })).toHaveCount(1);
    await expect(page.getByTestId('peer-name').filter({ hasText: 'relayed-cc03cc03' })).toHaveCount(1);
    // Measured below 1 ms: "<1 ms", not NO DATA; never measured: NO DATA.
    const row = (id: string) => page.locator('tr', { has: page.getByTestId('peer-name').filter({ hasText: id }) });
    await expect(row('relayed-cc03cc03').getByTestId('peer-rtt')).toHaveText('<1 ms');
    // RTT, RX and TX: never measured, and no bytes counted per peer.
    await expect(row('relayed-aa01aa01').getByText('NO DATA', { exact: true })).toHaveCount(3);

    // Topology: two nodes, the unmeasured one neutral, not OPTIMAL.
    const unmeasured = page.locator('g[aria-label="relayed-aa01aa01 node"]');
    const measured = page.locator('g[aria-label="relayed-bb02bb02 node"]');
    await expect(unmeasured).toHaveCount(1);
    await expect(measured).toHaveCount(1);
    await expect(unmeasured).toHaveAttribute('data-latency', 'Unmeasured');
    await expect(measured).toHaveAttribute('data-latency', 'Normal');
    await expect(page.locator('g[aria-label="relayed-cc03cc03 node"]')).toHaveAttribute('data-latency', 'Optimal');
    await expect(page.getByText('NOT MEASURED', { exact: true })).toBeVisible();

    // AVG RTT over the measured peers only, the one below 1 ms counted as 0:
    // (12.4 + 84.1 + 4.2 + 28.7 + 40 + 0) / 6.
    await expect(page.getByTestId('topology-avg-rtt')).toHaveText('28.2 ms');

    await unmeasured.click();
    await expect(page.getByText('NODE INSPECTOR: relayed-aa01aa01')).toBeVisible();
    await page.locator('g[aria-label="relayed-cc03cc03 node"]').click();
    await expect(page.getByText('NODE INSPECTOR: relayed-cc03cc03')).toBeVisible();
    await expect(page.getByText('<1 ms', { exact: true }).last()).toBeVisible();
    // Several peers share the tunnel's counters: no bytes per peer, NO DATA, not 0 B.
    await expect(page.getByTestId('topology-rx-tx')).toHaveText('NO DATA / NO DATA');
    await expect(row('relayed-cc03cc03')).not.toContainText('0 B');
  });

  test('41. Certificate card: yipd sent no certificate details, so lifetime and renewals read NO DATA', async ({ page }) => {
    await page.addInitScript(() => {
      (window as unknown as { __YIP_PREVIEW_CERT_NO_DETAILS__?: boolean }).__YIP_PREVIEW_CERT_NO_DETAILS__ = true;
    });
    await page.goto('/');
    await expect(page.getByText('NODE CERTIFICATE (YIPD)')).toBeVisible();
    const lifetime = page.getByText('CERTIFICATE LIFETIME', { exact: true }).locator('..');
    await expect(lifetime).toContainText('NO DATA');
    await expect(lifetime).not.toContainText('EXPIRED');
    await expect(lifetime).not.toContainText('0s');
    await expect(page.getByText('RENEWALS', { exact: true }).locator('..')).toContainText('NO DATA');
    // No renewal marker at a made-up threshold.
    await expect(page.locator('[title="yipd renewal threshold"]')).toHaveCount(0);
  });

  test('42. A peer never reached is NOT CONNECTED: not online, not a relay hop; the local node has no byte counts', async ({ page }) => {
    await page.addInitScript(() => {
      (window as unknown as { __YIP_PREVIEW_UNREACHED_PEER__?: boolean }).__YIP_PREVIEW_UNREACHED_PEER__ = true;
    });
    await page.goto('/');

    // Five peers known, four with an established session.
    await expect(page.getByText('never-reached-peer').first()).toBeVisible();
    await expect(page.getByText('4 ONLINE')).toBeVisible();
    await expect(page.getByText('5 ONLINE')).toHaveCount(0);
    const row = page.locator('tr', { has: page.getByTestId('peer-name').filter({ hasText: 'never-reached-peer' }) });
    await expect(row.getByTestId('peer-transport')).toHaveText('NOT CONNECTED');
    await expect(row).not.toContainText('RELAY HOPS');
    // Latency, RX and TX: nothing measured or counted.
    await expect(row.getByText('NO DATA', { exact: true })).toHaveCount(3);
    await expect(row).not.toContainText('0 B');

    // Topology: counted neither as direct nor as relay (2 + 2 of the four).
    await expect(page.getByText('RELAYS:', { exact: true }).locator('..')).toContainText('2');
    await expect(page.getByText('DIRECT:', { exact: true }).locator('..')).toContainText('2');

    // The local node is selected first: nothing counts its bytes.
    await expect(page.getByTestId('topology-rx-tx')).toHaveText('NO DATA / NO DATA');

    await page.locator('g[aria-label="never-reached-peer node"]').click();
    await expect(page.getByText('NODE INSPECTOR: never-reached-peer')).toBeVisible();
    await expect(page.getByTestId('topology-not-connected')).toHaveText('NOT CONNECTED');
    const inspector = page.getByText('NODE INSPECTOR: never-reached-peer').locator('..');
    await expect(inspector).not.toContainText('DERP RELAY');
    await expect(inspector).not.toContainText('DIRECT P2P');
  });

  test('43. While yipd streams frames, the periodic status refresh keeps their figures', async ({ page }) => {
    // Paused: time moves only with runFor, so the refresh lands on a known frame.
    await page.clock.install({ time: new Date('2026-01-01T00:00:00Z') });
    await page.clock.pauseAt(new Date('2026-01-01T00:00:01Z'));
    await page.addInitScript(() => {
      (window as unknown as Record<string, unknown>).__yipTestTelemetry = true;
    });
    await page.goto('/');
    const down = page.getByTestId('throughput-down');
    // The snapshot's demo figure (it varies), before any frame.
    await expect(down).toContainText('Mbps');
    await page.waitForFunction(() => '__yipFeedTelemetry' in window);
    const feed = (seq: number) =>
      page.evaluate((seq) => {
        const w = window as unknown as Record<string, (f: unknown) => void>;
        w.__yipFeedTelemetry({ seq, down_mbps: 12.3, up_mbps: 4.5, fec_recovery_rate: null, avg_rtt_ms: 7.7 });
      }, seq);
    await feed(1);
    await expect(down).toContainText('12.3');
    // One frame a second. Frame 16 comes 15 s after the start-up refresh,
    // so it also refreshes status and the certificate. No frame follows it:
    // a later frame would put its figures back over a refresh that dropped
    // them, and hide the bug.
    for (let seq = 2; seq <= 16; seq++) {
      await page.clock.runFor(1000);
      await feed(seq);
    }
    // The refresh has settled (it only awaits resolved promises here).
    await page.waitForTimeout(300);
    await expect(down).toContainText('12.3');
    await expect(page.getByTestId('throughput-up')).toContainText('4.5');
  });

  test('38b. Kill switch: not shown off Linux (its helper is yip-netguard)', async ({ page }) => {
    // Playwright's Desktop Chrome reports a Windows user agent.
    await page.goto('/');
    await expect(page.getByRole('heading', { name: 'SPLIT-TUNNEL FILTERING & EXCLUSION ENGINE' })).toBeVisible();
    await expect(page.getByTestId('killswitch-card')).toHaveCount(0);
  });

  test.describe('on a Linux desktop', () => {
    test.use({
      userAgent:
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    });

    test('44. Kill switch: LAN and forwarding are described and off by default; arm, disarm, and a state error is shown', async ({ page }) => {
      await page.goto('/');
      const card = page.getByTestId('killswitch-card');
      await expect(card).toBeVisible();
      await expect(card.getByTestId('killswitch-state')).toHaveText('OFF');
      await expect(card.getByTestId('killswitch-allow-lan')).not.toBeChecked();
      await expect(card.getByTestId('killswitch-allow-forward')).not.toBeChecked();
      await expect(card).toContainText('DNS to the LAN stays blocked');
      await expect(card).toContainText('replies to SSH from the LAN');
      await expect(card).toContainText('containers and virtual machines');
      await expect(card).toContainText('only be armed while yipd');
      // Said before arming: the internet goes away, and what is not covered.
      await expect(card.getByTestId('killswitch-offline-warning')).toContainText('websites');
      await expect(card).toContainText('any program on this computer');
      await expect(card).toContainText('bridge or macvlan');
      await expect(card.getByTestId('killswitch-exit-node')).toHaveCount(0);

      await card.getByTestId('killswitch-allow-lan').check();
      await card.getByRole('button', { name: 'Arm', exact: true }).click();
      await expect(card.getByTestId('killswitch-state')).toHaveText('ARMED');
      await expect(card.getByTestId('killswitch-allow-lan')).toBeChecked();
      await expect(card.getByTestId('killswitch-allow-forward')).not.toBeChecked();

      await card.getByRole('button', { name: 'Disarm' }).click();
      await expect(card.getByTestId('killswitch-state')).toHaveText('OFF');
    });

    test('44c. Kill switch: refused for an exit-node profile, with the reason', async ({ page }) => {
      await page.goto('/');
      await page.getByRole('button', { name: /us-east-exit/i }).click();
      const card = page.getByTestId('killswitch-card');
      await expect(card.getByTestId('killswitch-exit-node')).toContainText("can't be armed for an exit node");
      await expect(card.getByTestId('killswitch-arm')).toBeDisabled();
      await expect(card.getByTestId('killswitch-state')).toHaveText('OFF');
    });

    test('44d. Kill switch: the periodic refresh keeps a changed setting, and Arm sends what is shown', async ({ page }) => {
      await page.clock.install();
      await page.goto('/');
      const card = page.getByTestId('killswitch-card');
      const lan = card.getByTestId('killswitch-allow-lan');
      await lan.check();
      await card.getByTestId('killswitch-arm').click();
      await expect(card.getByTestId('killswitch-state')).toHaveText('ARMED');
      await expect(lan).toBeChecked();
      // Changed back just before arming again; a refresh passes in between.
      await lan.uncheck();
      await page.clock.runFor(6000);
      await page.waitForTimeout(200);
      await expect(lan).not.toBeChecked();
      await card.getByTestId('killswitch-arm').click();
      const sent = await page.evaluate(
        () => (window as unknown as Record<string, { allowLan: boolean }>).__yipLastKillSwitchArm,
      );
      expect(sent.allowLan).toBe(false);
    });

    test('45b. Kill switch: a state that cannot be trusted is UNKNOWN, never ARMED', async ({ page }) => {
      await page.addInitScript(() => {
        (window as unknown as Record<string, unknown>).__yipMockKillSwitchUnknown =
          "the kill switch's state is unknown: /run/yip-netguard/status.json is 100 s old";
      });
      await page.goto('/');
      const card = page.getByTestId('killswitch-card');
      await expect(card.getByTestId('killswitch-state')).toHaveText('UNKNOWN');
      await expect(card.getByTestId('killswitch-error')).toContainText('100 s old');
    });

    test('45c. Kill switch: after a first UNKNOWN read, the form is filled from the first saved state', async ({ page }) => {
      await page.clock.install();
      await page.addInitScript(() => {
        (window as unknown as Record<string, unknown>).__yipMockKillSwitchUnknown =
          "the kill switch's state is unknown: /run/yip-netguard/status.json is missing";
      });
      await page.goto('/');
      const card = page.getByTestId('killswitch-card');
      await expect(card.getByTestId('killswitch-state')).toHaveText('UNKNOWN');
      // The watch service comes up; the kill switch is armed with the LAN allowed.
      await page.evaluate(() => {
        const w = window as unknown as Record<string, unknown>;
        delete w.__yipMockKillSwitchUnknown;
        w.__yipMockKillSwitchArmedWith = {
          tunnel_ifname: 'yip0',
          exit_node: false,
          allow_lan: true,
          allow_forward: false,
        };
      });
      await page.clock.runFor(6000);
      await expect(card.getByTestId('killswitch-state')).toHaveText('ARMED');
      await expect(card.getByTestId('killswitch-allow-lan')).toBeChecked();
      await expect(card.getByTestId('killswitch-allow-forward')).not.toBeChecked();
    });

    test('45. Kill switch: an unreadable state file is shown as an error, not as off', async ({ page }) => {
      await page.addInitScript(() => {
        (window as unknown as Record<string, unknown>).__yipMockKillSwitchError =
          'the saved kill-switch state is unreadable (killswitch.json: expected value); the kill switch is meant to be on';
      });
      await page.goto('/');
      const card = page.getByTestId('killswitch-card');
      await expect(card.getByTestId('killswitch-error')).toContainText('unreadable');
      await expect(card.getByTestId('killswitch-error')).toContainText('meant to be on');
      // Not OFF beside an error saying it is meant to be on.
      await expect(card.getByTestId('killswitch-state')).toHaveText('NOT IN FORCE');
      // Disarm stays possible, to reset it.
      await expect(card.getByRole('button', { name: 'Disarm' })).toBeEnabled();
    });
  });
});
