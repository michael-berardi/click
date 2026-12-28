# Privacy

Click is an offline-first local compiler and HTTP server.

- **No telemetry**: Click collects no analytics, usage statistics, crash reports, or build metadata.
- **Zero third-party network requests at build or serve time**: `click new`, `click build`, `click check`, `click serve`, `click dev`, and `click bench` make zero outbound network connections.
- **Explicit porting requests**: `click port` connects only to the origin URL you supply (and embedded third-party assets on that page when headless `--render` is enabled; pass `--no-render` for strict origin-only HTML fetching), refusing cross-origin redirects and private/IMDS addresses.
- **Optional anonymous update check**: When run interactively in a TTY (and not in CI), `click` checks the public GitHub Releases endpoint at most once per 24 hours with no cookies, no identifiers, and no host telemetry. Set `CLICK_NO_UPDATE_CHECK=1`, `DO_NOT_TRACK=1`, or run `click update --disable` to turn it off permanently.
- **Local state**: Update state lives in `~/.cache/click` (Linux), `~/Library/Caches/click` (macOS), or `%LOCALAPPDATA%\click\cache` (Windows) with `0600` permissions on POSIX; build caches stay inside the project's `.click-cache/` with bounded pruning.
