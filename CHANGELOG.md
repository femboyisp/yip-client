# Changelog

## Unreleased

This version speaks the yip 0.3.0 protocol. A phone on it does not connect to
yipd 0.2.x, and one on an older build does not connect to yipd 0.3.0: update
the whole mesh.

### Added

- Mobile: meshes with an obfuscation key (`obf_psk`). The phone took the key
  from a profile or ticket but sent plain packets, so it could not join such
  a mesh. An invalid key now stops the tunnel from starting.
- Mobile: a peer that does not answer directly is reached over the relay, and
  the session moves back to the direct path once that works. If neither
  answers, the next handshake starts at the peer's known address again.
- Mobile: a session whose data stays unanswered for 15 seconds is replaced by
  a new one, as in yipd. After yipd restarted, the phone had to be
  reconnected by hand.
- Mobile: a device has its own ML-KEM seed (`local_pq_seed`), as in yipd
  0.3.0. Tickets, profiles and key backups carry it, and it is redacted like
  the other keys. A profile made without one keeps working as before.
- Tests of the phone engine against the released yipd, yip-rendezvous and
  yip-ctrl: direct, obfuscated and relayed sessions, rekeys, moving to
  another address, and enrolment. CI runs them.
- Linux: a kill switch card in the desktop app, backed by the `yip-netguard`
  helper. While it is armed nothing leaves outside the yip tunnel, even if
  yipd stops; it survives reboots and firewall reloads. Two settings, both
  off by default, let this computer or its containers reach the local
  network (DNS and name discovery stay blocked). Members of the `yip` group
  can arm it without a password only while the tunnel is up. See "Linux
  Kill Switch" in the client guide, including what it can't let through
  yet (TLS peers without a fixed address, relays and controllers given by
  name) and what it does not cover. While it is armed the internet is
  blocked; it can't be armed for an exit node yet.

### Fixed

- Mobile: the apps leave the phone's own DNS alone unless you enter servers.
  Android sent every app's lookups to 1.1.1.1 and 8.8.8.8 by default. On iOS,
  servers you enter now answer every name, not only `.yip` and `.femboy`.
- Android: IPv4 keeps working beside the tunnel whatever DNS servers are set.
- Mobile: the tunnel follows the phone to another network. It opens a new
  socket, looks its relays up again and contacts them and its peers at once.
  Connecting without a network used to leave it without relays for good.
- Mobile: a peer counts as online only if it was heard from in the last three
  minutes, and the peer list says when that was. The apps also say so when the
  tunnel is up but no device has answered.
- Mobile: a connection that can't start shows the reason.
- Mobile: an idle phone sends each connected peer a small packet with every
  keepalive, so idle phones keep showing each other as online.
- Android: "Start over" also works when the key that protects the saved
  networks is still there but can no longer be used.
- iOS: after "Try again" reads the saved networks, a tunnel that was already
  running reports to the yipmesh.tech directory again.
- iOS: relays listed in a ticket are kept, shown before you add it, and used.
- Android and iOS: traffic to a peer's own mesh address goes into the tunnel.
  The phone had routes only to itself and to addresses in `fd00:7969:70::/48`,
  so a peer with the address yip derives from its key was out of reach. Routes
  to new peers are added while connected, without a new handshake.
- Mobile: with several peers, each packet goes to the peer with its address.
- Mobile: in a mesh without a CA, the phone connects only to its exit
  gateway and to peers from the controller or a lookup. A yipd that lists the
  phone as a static peer can't connect to it without one of these.
- Mobile: in a mesh with a CA, a member the phone did not know yet can connect
  to it over the relay. The phone asks the relay for that member's record.
- Mobile: the relay is no longer listed and counted as a peer.
- Android: connecting no longer blocks the app while relay names are looked
  up, and a disconnect takes effect at once.
- Android: the tunnel starts again with its profile after the system stopped
  the service. The app now tells Android that it does not support the
  always-on VPN setting, which left the phone without a connection.
- Android and iOS: starting and stopping the tunnel is more robust.
- Linux: `zbus` is updated to 6.10.0 (RUSTSEC-2026-0740). With older versions
  one D-Bus message could cut the program off from D-Bus or use up its memory.
- Linux: `zbus` is updated to 6.12.0 (RUSTSEC-2026-0752). Older versions could
  deadlock, and a D-Bus service then stopped answering.
- Android, iOS and macOS: editing a profile keeps its keys, certificate,
  relays and controller. Saving an edit erased them.
- All apps: saved networks that can't be read are left as they are, and the
  app says so and saves nothing over them. The list came up empty before, and
  the next change replaced it. The desktop app also wrote its new list to
  whatever folder it was started in.
  On the phones and the Mac you can try again, or start with an empty list if
  the data is damaged for good.
- Android: a new vault key is never made while networks encrypted with the old
  one are stored, and a failed save is shown.
- iOS and macOS: old plaintext copies are removed only once the Keychain holds
  the networks.
- iOS and macOS: a failed Keychain write no longer deletes the stored item
  first, and a locked Keychain is an error, not a silent switch to memory.
- Desktop: a network whose removal can't be saved stays in the list.
- Desktop: the DNS and FEC cards show and save the settings of the selected
  network. After a switch they could save the last network's.
- Docs: removed a benchmark table and speed claims that no measurement backs,
  and link to yip's published benchmarks instead. Corrected what the guides
  say about key storage, routing modes, FEC on phones, control commands,
  addresses, packages and Windows. Removed a test that simulated FEC without
  running any yip code.
- Mobile: the tunnel could stop for good when the app read its status at the
  moment the engine updated its peers.
- Desktop: the peer list loads again with yipd 0.3.0. A peer that has both
  an operator alias and a resolved name (yip #508) made the whole list fail
  with "duplicate field `name`". The alias is shown first, then yipd's
  resolved name, then the controller's name (yip #596); fields the app does
  not know are ignored.
- Desktop: a name the peer claimed itself, or one the controller only
  suggested, is marked "(unverified name)". A controller's name that differs
  from the shown one, and a resolved DNS name that is more than the alias,
  are shown next to it.
- Desktop: live telemetry no longer renames peers. A peer without an alias
  used to flip between its name and hex digits every frame.
- Desktop: MagicDNS lookups follow yipd's resolved names first, so with a
  name conflict the list order no longer picks the peer. A controller's name
  only resolves when exactly one peer has it. Answers no longer claim to be
  DNSSEC-authenticated, because nothing validates DNSSEC.
- Desktop: the MagicDNS lookup tester no longer makes up an answer for a
  name outside the mesh (a fixed address and latency per DoH provider). It
  says the name is not a mesh name and that the system's DNS answers it. It
  shows a latency only for a mesh peer, and then it is that peer's measured
  RTT. Profiles no longer come with two sample DNS records whose addresses
  were not valid; saved profiles drop them when read (a record of your own
  with the same name and another address is kept).
- Desktop: the MagicDNS tester and the topology view mark a peer's name
  "(unverified name)" as the peer list does. When other peers also answer
  to the queried name (say a name a peer chose for itself that is another
  peer's alias), the tester shows the peer yipd uses and says there is a
  conflict. The marker belongs to the name that matched (an aliased peer
  found by the name it chose itself is marked, found by its alias it is
  not), and a long name no longer hides it.
- Desktop: the latency panel's p50/p90/p99 and jitter read NO DATA instead
  of 0.0 ms. Nothing records individual RTT samples (yipd reports the round
  trip of each peer's last handshake), so there are no percentiles to show.
- Desktop: the topology view no longer shows a made-up hop metric of 10,
  20 or 30, and the routing table is hidden: nothing reports routes yet. A
  peer with no measured RTT is drawn grey (NOT MEASURED), not OPTIMAL, and
  is left out of AVG RTT.
- All apps: an RTT is "not measured" only when none was reported. yipd and
  the mobile engine count whole milliseconds, so a LAN peer reported as 0
  reads "<1 ms" (and counts in averages) instead of NO DATA.
- Desktop: two relayed mobile peers (both shown as "relayed") are two rows
  and two topology nodes again: rows and nodes are keyed by the peer's key,
  not its address.
- Desktop: the DNS card no longer shows "TLS 1.3 / HTTP/2" or "443 (DoH) /
  853 (DoT)" and is no longer titled an encrypted resolver; the app sends no
  DNS over HTTPS or TLS. The DoH choice is shown as a saved setting.
- Desktop: a manual rekey's audit entry shows its epoch as a dash, not
  `e:0` (yipd's reply names none). The handshake count and security margin
  start at 0, not 1 and 320 bits.
- Desktop: the split-rule warning is read after the new status, and
  disconnecting a mobile tunnel forgets its last throughput reading.
- Android, iOS and macOS: the NAT card is hidden until the engine reports a
  probe result, instead of always showing "Open Internet" and 0.0 ms.
- Android, iOS, macOS and Tauri mobile: a name the controller gave a peer is
  marked "(unverified name)". A peer with no measured RTT reads "not
  measured" in grey and is left out of the average; the latency card counts
  only measured readings and no longer shows a jitter (it was 1.2 ms with
  no data, and the polled readings are not samples). A peer with no handshake yet reads "no handshake yet", not "rekey 0s
  ago".
- iOS: a key backup file is read with a size limit and refused one byte
  past it, off the main thread, instead of being read whole first.
- Mobile: the peer list shows the RTT and key exchange the tunnel engine
  measured (not measured and "unknown" until it has; below 1 ms reads
  "<1 ms") instead of a fixed 12 ms and ML-KEM-768, a relayed peer as
  relayed rather than direct, and tunnel byte totals only when there is one
  peer (NO DATA with two or more, not 0 B). Throughput is a rate between
  readings, not the total since connecting. A manual rekey's audit entry no
  longer names an algorithm yipd did not report.
- All apps: throughput with no measurement (the first reading, a counter
  reset, yipd gone) reads NO DATA on desktop and a dash on mobile instead of
  0.0 Mbps, and the graph leaves a gap instead of a zero point.
- Desktop: the topology's local node reads NO DATA for RX / TX instead of
  0 B (nothing counts them).
- All apps: a peer that was never reached is NOT CONNECTED, not a relay hop,
  and only peers with an established session (desktop: yipd's `state`;
  mobile: a completed handshake) count as online. The mobile peer list is
  cleared when the tunnel stops, and a new tunnel starts with an empty
  latency graph.
- Android, iOS and macOS: the latency card is titled "ROUND-TRIP LATENCY";
  there is no jitter measurement. Desktop: the header reads "YIPD CONNECTED"
  rather than "MESH SYNCHRONIZED" (it says yipd answers, not that the mesh
  is in sync).

### Changed

- All yip crates come from crates.io at 0.3.0 instead of a git revision, and
  the app's version is 0.3.0.
- Mobile: the engine follows yipd 0.3.0's handshake (sender timestamps, the
  header check, cookies under load, large handshakes in parts), registers
  with relays by answering their challenge, and follows a peer to a new
  address only once that address has answered.
- CI installs and upgrades the released yip 0.3.0 package, and checks the
  upgrade of a mixed mesh from 0.2.1 to it.
- Desktop: connecting to a profile, or editing its split rules, pushes that
  profile's split-tunnel rules to yipd, replacing split rules set with the
  yipd CLI (#110).
- Desktop: opening the app, or the app reconnecting to yipd's telemetry
  stream (for example after yipd restarts), checks yipd's split rules
  against the active profile's, because yipd keeps split rules in memory
  only. It pushes the profile's rules only when yipd's split tunnel is off
  (a restarted yipd); split rules set with the yipd CLI are kept and the
  split card offers to replace them (see the entry on comparing first
  below). When the active profile has no split settings, or no profile is
  active, nothing is pushed, unless a split warning is shown (for example
  after a Connect while yipd was stopped): then the check runs and clears
  it once yipd's rules match (#110, #115).
- Desktop: when the profile shown in the window is not the active one
  (picked while yipd was stopped, just restored, or none saved), the split
  card says its rules are not applied; select it again to switch (#110).
- Desktop: before pushing after app start or a stream reconnect, the app
  compares yipd's split rules with the active profile's. Matching rules are
  left alone; when yipd's split tunnel is off (a restarted yipd) the
  profile's rules are pushed; when yipd holds different rules (set with the
  CLI, say) they are not overwritten: the split card shows both and offers
  to replace yipd's rules with the profile's. When yipd cannot say which
  rules it holds (an error, a timeout or an unknown command), nothing is
  pushed either: the card says "Could not read yipd's split rules; this
  profile's rules may not be applied" with the same button, the tray shows
  the warning, and the app reads them again with a backoff (1 s up to 30 s)
  while yipd answers; an unknown command is not retried (#115). A split
  warning alone never leads to overwriting different rules (#115).
- Desktop: split tunnel is turned off in yipd only when yipd explicitly
  refuses a profile's rules, and the warning then says that traffic the
  rules blocked now flows. After a timeout or a dropped connection the app
  reads yipd's rules back; if that fails too, yipd is left as it is and the
  warning says its split state is unknown. Invalid rules are not sent and
  yipd keeps the rules it had (#115).
- Desktop: every request to yipd has a time limit, and a telemetry stream
  that goes quiet counts as ended, so a hung yipd cannot block later
  split-rule pushes (#115).
- Desktop: a failed tray action (switch, save) is shown in the window, not
  only on stderr (#115).
- Desktop: importing an enrolment ticket keeps every credential it carries
  (keys, certificate, CA key, roots, PSK, endpoint, overlay address). It is
  parsed in Rust, shown as a preview first, and always added as a new
  profile with a random id: it never replaces a profile and never switches
  to it. Settings beyond a normal ticket, or a profile with the same name
  or network, need explicit confirmation; a parameter given twice is
  refused (#115).
- Desktop: when yipd runs a different network than the active profile's
  (yipd joins the network its own yipd.conf names), a banner says so. It
  is worked out from yipd's status on every refresh, so it shows from app
  start and goes once yipd runs the right network. An empty or missing
  network id (yipd without CA membership) is treated as unknown, not as a
  different network (#115).
- **yip-core links the real yip crates, and the desktop path uses only them.** Those crates are `yip-proto`, `yip-wire`, `yip-crypto`, `yip-transport`, `yip-rendezvous`, `yip-membership` and `yip-device`, pinned to a yip main commit until 0.3.0 is on crates.io (`TODO(0.3.0)` in `crates/yip-core/Cargo.toml`). The mobile engine still has its own payload cipher and key derivations; replacing them is open on #52. (#52)
- **The desktop talks to the local `yipd` over its versioned control socket** (control protocol v1, femboyisp/yip#369) and runs no tunnel itself. Connect attaches the app to yipd; Disconnect detaches it, and the tunnel keeps running under the yipd service. (#52)
- **One tunnel state machine** (Disconnected, Connecting, Connected, Reconnecting, Error) with an explicit transition table drives the desktop UI. The mobile engine also uses it. (#52)
- Each yipd link moves the state machine only through a lease on its own connection attempt, so a detached link that is still winding down can no longer reset a newer attempt to Disconnected. (#52)
- Certificates are encoded and verified with `yip-membership`, not a copy of its wire layout. (#52)

### Added

- `yip_core::control`: a typed control client (`ControlClient`, `ControlConnection`, `TelemetryStream`, `DaemonLink`) with typed errors that tell the user what to do:
  - yipd not running
  - not in the `yip` group
  - the role a command needs (read, operate, admin)
  - version mismatch
  - busy or shutting down
- `device::LinuxTun` and `device::WintunDevice` implement `TunnelDevice`. (#52)
- The UI shows the yipd link state and the reason it failed. (#52)
- `scripts/netns-yipd-e2e.sh`: the desktop app against a stock yipd in network namespaces, with traffic. (#52)

### Removed

- On the desktop, the in-app "hybrid handshake" (`negotiate_hybrid_handshake`, the TEST HYBRID REKEY button). It ran both ends in-process with a zero PSK. (#52)

### Security

- **The client no longer falls back to `/tmp/yipd.sock` or `~/.yip/yipd.sock`**, which any local user could bind to pose as yipd. It also verifies the server before sending anything:
  - **Unix:** socket and directory ownership, plus the server's uid via `SO_PEERCRED` / `getpeereid`.
  - **Windows:** the pipe's owner SID and the server process's user SID, with the server PID re-checked.
  - **Overrides:** `YIP_DAEMON_UID` / `YIP_DAEMON_SID` name a non-default service account. (#52)
- `wintun.dll` is loaded only from an absolute path. (#52)
