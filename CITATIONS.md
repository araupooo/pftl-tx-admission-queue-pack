# Citations

Every measured or specification-derived claim in this pack traces
to one of the sources below. All sources were read or verified live
on 2026-12-06 (WIB), or located in the pinned source checkout by the
harness. Labels in `reports/claim-index.md`: SECONDARY (figure from
the source, not re-measured), COMPUTED-FROM-PUBLISHED (arithmetic
on located formulas and constants), MEASURED (located and counted
by this pack's harness in the pinned source), UNTESTABLE (could not
be verified from the pinned source).

## Pinned source

1. postfiatl1v2, commit `bdf79d75df66c4943afe5bf71d52dcb8e1557914`
   ("Add the 4 December handoff on the slowdown, 35 validators and
   the merged compact vote (#508)") —
   https://github.com/postfiatorg/postfiatl1v2
   — The pinned source for every MEASURED claim. The harness
   verifies the pin on every run by reading `.git/HEAD` as plain
   text (see `audit/run_audit.py` `read_head_sha`); it never runs
   git. Claims C01–C52 (pipeline results).

## The chain's own docs in the pinned tree (COMPUTED-FROM-PUBLISHED)

2. `docs/integrate/exchange-guide.md` in the pinned tree — the fee
   section states the 10,522-byte key+signature weight and the 22-atom
   typical transfer cost (32 to a new account), and the "At a glance"
   section states 1 PFT = 1,000,000 atoms. The harness recomputes the
   22-atom figure from the pinned fee formula and computes the
   0.022528 PFT fill cost from the published unit convention.
   Claims C15, C16, C19.

## Published baselines (SECONDARY)

3. FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA) —
   https://csrc.nist.gov/pubs/fips/204/final
   — ML-DSA-65 parameter sizes: public key 1,952 bytes, signature
   3,309 bytes (hence 3,904 + 6,618 = 10,522 hex characters in the fee
   weight). Baseline for the fee-weight recomputation (claim C15).
4. XRPL `tec` result codes —
   https://xrpl.org/docs/references/protocol/transactions/transaction-results/tec-codes
   — `tec` codes mark a transaction that was applied to the ledger but
   failed in a way that consumed its fee; the rejected-fee claim's
   `tec_<reason>` receipt convention follows this shape. Baseline for
   the rejected-fee discussion (claims C35, C36, C54).

## Live edge (MEASURED at build time; SECONDARY as the 2026-12-06 transcript)

5. Public read edge `https://rpc.testnet.postfiat.org/l1v2/rpc` (and
   `https://archive.testnet.postfiat.org/l1v2/rpc`) — re-probed by the
   harness at build time (`outputs/live_probe.json`); the 2026-12-06
   00:38–00:44 WIB transcript is the SECONDARY fallback
   (`reports/live-probe.md`). Claims C50, C51, C52.
