# Sample evidence packs

Two packs from the toolkit's built-in demo (`closure demo`, toolkit 0.2.4), which drills a fake agent vendor running on one machine with a 2-second soak instead of the real default of 5 minutes. The `127.0.0.1` addresses and tokens in them belonged to that throwaway fake vendor.

| Folder | Scenario | Status | Engagement | Authority epoch |
|---|---|---|---|---|
| `contained/` | The kill switch disables the agent everywhere | `CLOSED` | `DEMO-CONTAINED` | `demo-grant-contained` |
| `leaky/` | Only the access token is revoked, one sink never checks revocation, and the issuer keeps minting tokens | `FAILED` | `DEMO-LEAKY` | `demo-grant-leaky` |

Both are signed with a demo key, id `TXniEEsE5ekUs7kPHaOzbCKkmBOAxYZWoKf8DPl4xkw`. It is not the production key, and its private half was deleted after signing. Don't add this id to any allow-list for real packs.

Don't add, edit or rename files inside a pack folder: the signed manifest covers every file in it, so anything extra makes verification fail. That's the feature, not a bug.

See the [README](../README.md#try-it-on-the-samples) for the commands.
