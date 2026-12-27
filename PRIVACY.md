# Privacy

Click is an offline-first local compiler and HTTP server.

- **No telemetry**: Click collects no analytics, usage statistics, crash reports, or build metadata.
- **Zero third-party network requests at build or serve time**: `click new`, `click build`, `click check`, `click serve`, `click dev`, and `click bench` make zero outbound network connections.
- **Optional anonymous update check**: When run interactively in a TTY (and not in CI), `click` checks the public GitHub Releases endpoint at most once per 24 hours with no cookies, no identifiers, and no host telemetry. Set `CLICK_NO_UPDATE_CHECK=1`, `DO_NOT_TRACK=1`, or run `click update --disable` to turn it off permanently.
- **Local state**: Update cache lives in `~/.cache/click` (Linux) or `~/Library/Caches/click` (macOS) with `0600` permissions; build caches stay inside the project's `.click-cache/`.
