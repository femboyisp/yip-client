# Changelog

## Unreleased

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
