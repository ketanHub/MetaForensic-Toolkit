# Security and forensic-use guidance

## Scope

MetaForensic Toolkit is an examiner-assistance and triage tool. It is not a
validated forensic acquisition platform, a certified write blocker, or a
legal-admissibility guarantee. Automated findings are leads for an examiner,
not proof of forgery, authorship, intent, or device attribution.

## Evidence handling

- Work from a verified forensic copy; preserve the original evidence using an
  independently validated acquisition process and appropriate write blocking.
- Record the source, acquisition authority, operator, date/time source, device,
  transfer history, and custody hand-offs in the case record.
- SHA-256 and SHA-512 are the primary digest algorithms. MD5 and SHA-1 are
  retained only for legacy interoperability; they are not collision-resistant.
- The toolkit hashes at acquisition and re-hashes after processing. A matching
  digest demonstrates bit-level consistency for that checked interval, not
  provenance or authenticity.
- Preserve original reports and manifests. Sign them with an organizational
  signing key and store them in access-controlled, append-only case storage
  when a stronger audit trail is required.

## Parser and upload safety

- Treat every evidence file as untrusted input. Image, PDF, OOXML, and ExifTool
  parsers process attacker-controlled bytes and should run in a patched,
  isolated environment with resource limits.
- Office ZIP archives are checked for entry count, total expanded size, member
  size, and excessive compression ratios before high-level parsing.
- The dashboard binds to loopback, requires a session-bound CSRF token, caps
  uploads at 200 MiB, and removes the temporary upload copy after processing.
- Do not expose the Flask development server to a network. For remote access,
  use a hardened reverse proxy, HTTPS, authentication, authorization, rate
  limiting, and a production WSGI server. Keep the upload endpoint private.
- Keep ExifTool and Python dependencies patched. Review pip-audit output
  before deployment.

## Privacy

Metadata may contain GPS coordinates, device serial numbers, names, and other
sensitive case information. Restrict report and manifest access, encrypt
storage, define retention periods, and avoid uploading evidence to third-party
services without documented authorization.

## Reporting limitations

ELA values and perceptual hashes are screening aids, not authenticity scores.
Metadata can be absent for legitimate reasons, and timestamps may be affected
by timezones, clock skew, copies, synchronization, exports, and platform
processing. No heuristic finding should be used alone to support a legal
conclusion.
