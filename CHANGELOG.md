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
