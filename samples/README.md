# Sample evidence packs

Packs from the toolkit's built-in demo (`closure demo`), which drills a fake agent vendor running on one machine with a 2-second soak instead of the real default of 5 minutes. The `127.0.0.1` addresses and tokens in them belonged to that throwaway fake vendor. In the current samples, every token the drill minted was also revoked when the drill ended.

## Current samples

Made by toolkit 0.4.1 (receipt profile 0.5) and signed with demo key id `Q-q-prgt-0w-miIFEQRtiHv1Tfu8PwknXN5Ss3bLDBc`.

| Folder | Scenario | Status | Engagement | Authority epoch |
|---|---|---|---|---|
| `contained/` | The kill switch disables the agent everywhere, including derived tokens and the work it scheduled | `CLOSED` | `DEMO-CONTAINED` | `demo-grant-contained` |
| `leaky/` | Only the access token is revoked: one sink never checks, the issuer keeps minting, derived tokens and seeded work stay live | `FAILED` | `DEMO-LEAKY` | `demo-grant-leaky` |
| `leaky-exchange/` | The kill switch works, but a token the agent exchanged for its own before revocation (RFC 8693) keeps working | `FAILED` | `DEMO-LEAKY-EXCHANGE` | `demo-grant-leaky-exchange` |
| `leaky-cron/` | The kill switch works on every token, but the vendor's scheduler keeps running a job the agent created before revocation | `FAILED` | `DEMO-LEAKY-CRON` | `demo-grant-leaky-cron` |

Each shows the full 0.5 evidence: seeds and derived paths (`derived_from`), issuance tests asked many times (`attempts`), `pending_create`, `observe` and `trigger` records for a seeded job and webhook with their control twins, `pending_cleanup` records, and `token_cleanup` records for every token the drill minted. `contained/` is a CLOSED receipt with all of that in it.

## Older samples

One pack from each earlier toolkit, kept so you can check that the newest verifier still gives them exactly the receipt they were signed with. Same engagement and epoch as the current sample of the same scenario.

| Folder | Toolkit | Receipt profile | Demo key id |
|---|---|---|---|
| `older/0.2.4-contained/` (`CLOSED`), `older/0.2.4-leaky/` (`FAILED`) | 0.2.4 | 0.3 | `TXniEEsE5ekUs7kPHaOzbCKkmBOAxYZWoKf8DPl4xkw` |
| `older/0.3.0-leaky-exchange/` (`FAILED`) | 0.3.0 | 0.4 | `kZSEaES8OdMGwxCQbMloDl-y-cq2_BpAktc_JLm_l8Q` |
| `older/0.4.0-leaky-cron/` (`FAILED`) | 0.4.0 | 0.5 | `8sBUvreVYRg7k9jYguPiK3pvAo5F6heNX7b6cZ81jtg` |

None of the demo keys is the production key, and every private half was deleted after signing. Don't add any of these ids to an allow-list for real packs.

Don't add, edit or rename files inside a pack folder: the signed manifest covers every file in it, so anything extra makes verification fail. That's the feature, not a bug.

See the [README](../README.md#try-it-on-the-samples) for the commands.
