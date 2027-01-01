<!-- update-contract: v1 -->
# Updates

Click checks for new stable releases anonymously at most once every 24 hours when run interactively in a TTY outside CI.

- **Anonymous check**: A single HTTPS request (`--proto =https --tlsv1.2`) to the GitHub Releases API for `michael-berardi/click`. No cookies, tokens, analytics, or host identifiers are sent.
- **Non-blocking & CI-safe**: Checks run in a detached background process and print a one-line notice to stderr on the next interactive run. Never prints or runs in pipes, non-TTY shells, or when `CI`, `DO_NOT_TRACK`, or `CLICK_NO_UPDATE_CHECK` is set.
- **User controls**:
  - `click update` — download the verified release binary, check its SHA-256 against `SHA256SUMS`, save a rollback copy, and atomically replace the binary.
  - `click update --check` — check now without installing.
  - `click update --skip` — silence notices for the current latest version.
  - `click update --auto on|off|status` — opt in or out of automatic verified updates.
  - `click update --disable` — disable update checks permanently.
  - `click update --rollback` — atomically restore the previous binary from the HMAC-SHA256-verified rollback copy.
