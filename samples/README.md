# Sample evidence packs

Three packs from the toolkit's built-in demo (`closure demo`), which drills a fake agent vendor running on one machine with a 2-second soak instead of the real default of 5 minutes. The `127.0.0.1` addresses and tokens in them belonged to that throwaway fake vendor.

| Folder | Scenario | Status | Engagement | Authority epoch |
|---|---|---|---|---|
| `contained/` | The kill switch disables the agent everywhere | `CLOSED` | `DEMO-CONTAINED` | `demo-grant-contained` |
| `leaky/` | Only the access token is revoked, one sink never checks revocation, and the issuer keeps minting tokens | `FAILED` | `DEMO-LEAKY` | `demo-grant-leaky` |
| `leaky-exchange/` | The kill switch works, but a token the agent exchanged for its own before revocation (RFC 8693) keeps working | `FAILED` | `DEMO-LEAKY-EXCHANGE` | `demo-grant-leaky-exchange` |

`contained/` and `leaky/` were made by toolkit 0.2.4 (receipt profile 0.3) and signed with demo key id `TXniEEsE5ekUs7kPHaOzbCKkmBOAxYZWoKf8DPl4xkw`.

`leaky-exchange/` was made by toolkit 0.3.0 (receipt profile 0.4) and signed with a different demo key, id `kZSEaES8OdMGwxCQbMloDl-y-cq2_BpAktc_JLm_l8Q`. It shows the 0.4 additions: a `seed` record that mints the exchanged token before revocation, a path with `derived_from`, and issuance tests asked many times (`attempts` in `receipt.json`).

Neither demo key is the production key, and both private halves were deleted after signing. Don't add either id to any allow-list for real packs.

Don't add, edit or rename files inside a pack folder: the signed manifest covers every file in it, so anything extra makes verification fail. That's the feature, not a bug.

See the [README](../README.md#try-it-on-the-samples) for the commands.
