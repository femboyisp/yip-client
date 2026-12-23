# Changelog

## Unreleased

### Changed

- Desktop: connecting to a profile, or editing its split rules, pushes that
  profile's split-tunnel rules to yipd, replacing split rules set with the
  yipd CLI (#110).
- Desktop: opening the app, or the app reconnecting to yipd's telemetry
  stream (for example after yipd restarts), replaces split rules set with
  the yipd CLI when the active profile has its own split settings. The
  active profile's rules are pushed then, because yipd keeps split rules in
  memory only. When the active profile has no split settings, or no profile
  is active, nothing is pushed and rules set with the CLI stay, unless a
  split warning is shown (for example after a Connect while yipd was
  stopped): then the push clears it (#110).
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
  profile's rules may not be applied" with the same button (#115).
- Desktop: every request to yipd has a time limit, and a telemetry stream
  that goes quiet counts as ended, so a hung yipd cannot block later
  split-rule pushes (#115).
- Desktop: a failed tray action (switch, save) is shown in the window, not
  only on stderr (#115).
