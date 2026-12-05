# Live Probe — PFTL Transaction-Admission and Queue DoS

Pinned source: postfiatl1v2 @ `bdf79d75`.

The public read edge is probed again at every build; the current record is
in `outputs/live_probe.json` (timestamps included). The sentence below is
re-synced to the latest run by `scripts/sync_narrative.py`.

The public read edge answered at build time; mempool_status returned an empty pending list; submit is gated with 403 method_not_served_by_profile.

## Scope (re-scoped live leg)

The public read edge IS live, but it serves reads only. Official docs still
state that no public testnet is open — only the controlled devnet
`postfiat-wan-devnet-2` (6 Foundation validators). The edge is a
Foundation-run PUBLIC READ server for that devnet. The pack's live leg is
therefore READ-ONLY probes: no live submission, no live queue-full test, no
signing, no node run. The burst / replay / queue-full legs are harness
simulation mirroring the pinned Rust logic.

## Build-time re-probe

The harness re-probed the edge at build time (read-only methods, recorded in
`outputs/live_probe.json` with timestamps):

| Probe | Result |
|---|---|
| `GET /l1v2/healthz` (rpc edge) | HTTP 200 `{"ready":true}` |
| `GET /l1v2/healthz` (archive edge) | HTTP 200 `{"ready":true}` |
| `mempool_status` `{}` | HTTP 200, `{"pending":[]}` — mempool empty at probe time |
| `transfer_fee_quote` `{}` | param-shape error (`missing from`) |
| `transfer_fee_quote` `{from, to, amount: 1000000}` | HTTP 200, `rpc_transfer_fee_quote_failed: sender account ... not found` — the quote path reaches the ledger lookup |
| `mempool_submit_signed_transfer` `{}` (empty params — gating probe only; NO transaction, NO signature, nothing submittable) | HTTP 403 `method_not_served_by_profile` |

Request envelope (per the exchange guide, "RPC basics"): one JSON object,
`{"version":"postfiat-local-rpc-v1","id":"…","method":"…","params":{…}}` —
params must be an OBJECT, `id` must be a STRING, `version` is REQUIRED.

## Harness URL bug, fixed (pre-submit review)

An earlier build recorded the rpc-edge healthz probe as a connection error
in `outputs/live_probe.json` while this report's table already said HTTP
200 — the harness built the URL with `edge.replace("/rpc", "/healthz")`,
which also rewrote the `//rpc` inside the hostname and produced the
malformed host `https://healthz.testnet.postfiat.org/l1v2/healthz`. The
edge itself answers healthz (the independent 2026-12-06 probe got
`{"ready":true}` on it, and the archive edge worked only because its host
has no `/rpc`). The harness now builds the healthz URL by replacing only
the trailing `/l1v2/rpc` path segment, and the re-probe at this build
records HTTP 200 `{"ready":true}` for BOTH edges.

## 2026-12-06 probe transcript (SECONDARY fallback)

Probed 2026-12-06 00:38–00:44 WIB (= 2026-12-05 17:38–17:44 UTC) with curl
from the build VM. Full transcript: `probe-log-20261206.md` in the task
directory (outside the pack). Verbatim results:

1. `GET https://rpc.testnet.postfiat.org/l1v2/healthz`
   → HTTP 200, 1.88 s, `{"ready":true}`
2. `GET https://archive.testnet.postfiat.org/l1v2/healthz`
   → HTTP 200, 1.32 s, `{"ready":true}`
3. `POST https://rpc.testnet.postfiat.org/l1v2/rpc`
   `{"jsonrpc":"2.0","id":"probe-mempool_status","method":"mempool_status","params":{},"version":"postfiat-local-rpc-v1"}`
   → HTTP 200, 1.63 s:
   `{"version":"postfiat-local-rpc-v1","id":"probe-mempool_status","ok":true,"result":{"pending":[]},"error":null,"events":[{"event_type":"mempool_status","subject":"0","message":"mempool queried"}]}`
   Mempool EMPTY at probe time.
4. Same `mempool_status` on archive edge → HTTP 200, 2.11 s, identical `{"pending":[]}`.
5. `transfer_fee_quote` `{"from":"rHFd9HgQXaegmSj5oudYEtxspC23xKuJ5z","to":"<same>","amount":1000000}`
   → HTTP 200: `{"ok":false,"error":{"code":"rpc_transfer_fee_quote_failed","message":"rpc transfer_fee_quote failed: sender account 'rHFd9HgQXaegmSj5oudYEtxspC23xKuJ5z' not found"}}`
   Param-shape ladder observed first: `{}` → `missing from`; `+from` → `missing to`; `+to` → `missing or invalid amount`; `+amount` → sender-not-found (ledger lookup reached).
   Note: the address is a PFTL-testnet (network 2025) wallet address; it does not exist on the l1v2 ledger. Read-only quote, no signing.
6. `mempool_submit_signed_transfer` `{}` (EMPTY params — gating probe only; no tx, no signature, nothing submittable)
   → HTTP 403: `{"error":{"code":"method_not_served_by_profile","message":"rpc method 'mempool_submit_signed_transfer' is not served at this endpoint"},"ok":false}`
7. `get_height` / `get_current_height` → HTTP 403 `method_not_served_by_profile` (wrong method names; correct reads per the inventory are `status`/`blocks`, not probed).

Envelope errors learned (useful documentation):

- `GET /l1v2/rpc` (no path) → HTTP 405 `{"error":{"code":"method_not_allowed","message":"POST /rpc or GET /healthz"}}`
- Integer `id` → `rpc_parse_error: invalid type: integer '1', expected a string`
- Missing `version` → `rpc_parse_error: missing field 'version'`
- Array `params` → `rpc_protocol_error: rpc request params must be an object`

## Conclusion

Public edge live, reads served, mempool empty, writes NOT served (403
`method_not_served_by_profile`). Live leg of the pack is read-only probes
only; queue-full / burst / replay legs are harness simulation.
