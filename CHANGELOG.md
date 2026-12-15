# Changelog

## [0.7.0] - 2026-12-15

### Added

- Atomic groups (`(?>...)`) are now analysed instead of being skipped. A repeated atomic group is treated as non-backtracking, so `(?>a+)+`, `(?>a+)+b` and `(?>a|aa)+` are not flagged, while risky shapes inside the group (for example `(?>(a+)+)`) are still reported.
- On Python 3.10, which cannot compile atomic groups, they are still analysed statically instead of being reported as `invalid regex`; the timing step cannot measure them on that version.

## [0.6.0] - 2026-12-15

### Added

- Inline flags (`(?i)`, `(?i:...)`, ...) are now analysed instead of being skipped, so ReDoS shapes that use them are no longer missed.

## [0.5.0] - 2026-12-14

### Added

- Adjacent overlapping quantifiers are now reported as `overlapping_quantifier`
  even without an outer group (e.g. `a+a+`, `(a+)(a+)`), catching flat
  ReDoS shapes that previously slipped through.

## [0.4.0] - 2026-12-14

### Added

- Patterns that do not compile as Python regular expressions are reported in
  `skipped` with the reason `invalid regex`, instead of being silently ignored.

## [0.3.0] - 2026-12-13

### Added

- Named capture groups (`(?P<name>...)`, `(?<name>...)`) are now analysed instead of skipped.

## [v0.2.0] - 2026-12-13

### Added
- New rule `overlapping_quantifier`: a quantifier that repeats a group overlapping
  with another part of the same group.
- `--fix-hint`: print a concrete rewrite suggestion for each finding.
- `.github/workflows/release.yml`: tag `v*` builds wheel + sdist and publishes them.
- Corpus: 10 safe expressions that used to be flagged, now clean.

### Changed
- `dot_star_backtracking` no longer flags a single fixed suffix anchored at `$`.
- Version bumped to 0.2.0.

## [v0.1.0] - 2026-12-12

### Added
- Static ReDoS scan plus timing proof.
