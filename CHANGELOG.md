# Changelog

## Unreleased

### Fixed

- Desktop: the peer list loads again with yipd 0.3.0. A peer that has both
  an operator alias and a device name (yip #508) made the whole list fail
  with "duplicate field `name`". The alias is shown first, then the device
  name; the controller's name (yip #596) is used when neither is set, and
  fields the app does not know are ignored. MagicDNS also finds a peer by
  its device name or controller's name.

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
