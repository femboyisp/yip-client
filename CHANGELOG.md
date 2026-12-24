# Changelog

## Unreleased

### Fixed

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
  made-up byte counts (nothing counts them).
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
