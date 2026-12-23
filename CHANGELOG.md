# Changelog

## Unreleased

### Changed

- Desktop: opening the app, or the app reconnecting to yipd's telemetry
  stream (for example after yipd restarts), replaces split rules set with
  the yipd CLI when the active profile has its own split settings. The
  active profile's rules are pushed then, because yipd keeps split rules in
  memory only. When the active profile has no split settings, or no profile
  is active, nothing is pushed and rules set with the CLI stay (#110).
- Desktop: when the profile shown in the window is not the active one
  (picked while yipd was stopped, just restored, or none saved), the split
  card says its rules are not applied; select it again to switch (#110).
