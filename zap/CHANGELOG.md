# Changelog
All notable changes to this add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/1.0.0/).

## [Unreleased]

## [1.0.2] - Alpha
### Fixed
- Expanded false-positive suppression from a production-bundle noise sweep:
  file-path / npm module-specifier values under `*Key`/`token` keys, dotted
  config/telemetry keys, Azure AD B2C error codes, API resource-kind names,
  scheme descriptors and JS concatenation fragments; route/action enum and
  Azure B2C policy constants under password-family keys; JS literals (`void 0`),
  webpack/Nx chunk-hash maps, Salesforce record IDs, session-replay visitor IDs,
  request-tracing / correlation headers, sequential-alphabet sample keys, and
  documentation-example basic-auth credentials (`beep:boop`).
- The Z.ai key rule is keyword-gated so it no longer collides with Application
  Insights `request-id` / `traceparent` correlation IDs.
- Facebook / Square / `u+` token patterns no longer match inside embedded base64
  data. Genuine credentials are still reported.

## [1.0.0] - Alpha
### Added
- Passive scan rule that detects secrets, credentials, API tokens and PII
  exposed in live HTTP traffic: response bodies, JavaScript bundles, SSR state
  blobs (Next.js / Nuxt / Redux), and request headers/bodies.
- Unified 437-rule detection engine (158 format-anchored vendor tokens + 279
  context rules, loaded from YAML rule packs) plus generic key/value,
  connection-string, JWT, SSR-state, and PII detectors — shared verbatim with
  the OWASP SecretSifter Burp, desktop and browser editions.
- False-positive suppression gates (placeholder detection, entropy gating,
  public-key/CDN allowlisting) carried over from the Burp edition.
