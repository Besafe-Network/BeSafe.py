# besafe.py

Official Python client for the [BeSafe Network](https://besafe-network.com) Developer API v2 — cross-platform safety intelligence and enforcement for Discord & VRChat communities.

- **Sync and async clients** — use `besafe.Client` in scripts and `besafe.AsyncClient` inside discord.py bots and other asyncio apps
- **Fully typed** — TypedDicts for every request and response, `py.typed` included
- **Thin and honest** — responses are the API's JSON, no lossy remodelling

## Installation

```bash
pip install besafe.py
```

## Getting an API key

Apply at [besafe-network.com/request-api-key](https://besafe-network.com/request-api-key) or programmatically (see below). Keys come in three scopes:

| Scope | Access |
|---|---|
| `read` | Safety intelligence: user profiles, threat checks, age-verification checks, lookup, watchlist, banlist reads, guild settings reads |
| `write` | Everything in `read`, plus community contributions: filing reports, submitting appeals, adjusting reputation, submitting age verifications |
| `admin` | Everything in `write`, plus enforcement: bans, unbans, banlist writes, guild management |

`read` and `write` keys are issued through the public application review. `admin` keys are **not** available through the application flow — they are issued directly by BeSafe staff from the admin dashboard.

## Quick start

### Sync (scripts, Flask/Django, CLI tooling)

```python
import besafe

client = besafe.Client(api_key="bs_your_key_here")
# base_url defaults to https://besafe-network.com

# Lightweight threat check — use this in join gates
check = client.users.check("123456789012345678")
if check["isThreat"]:
    print(f"Threat detected: {check['threatLevel']} ({check['trustIndex']})")

# Full safety profile
profile = client.users.get("123456789012345678")
print(profile.get("ban", {}).get("isBanned"), profile.get("reputation", {}).get("score"))
```

### Async (discord.py bots)

```python
import besafe

client = besafe.AsyncClient(api_key="bs_your_key_here")

@bot.event
async def on_member_join(member):
    check = await client.users.check(str(member.id))
    if check["isThreat"]:
        await member.guild.ban(member, reason=f"BeSafe: {check.get('banReason') or 'watchlisted'}")
```

Both clients support context managers (`with` / `async with`) for clean connection teardown.

## API overview

### Read endpoints (any key tier)

```python
client.users.get(user_id)                 # full safety profile
client.users.check(user_id)               # lightweight threat check
client.users.check_batch(user_ids)        # up to 100 IDs in one call — roster scans
client.lookup(query)                      # cross-platform search
client.watchlist.list(limit=50)           # dangerous persons feed (optional severity=)

# Incremental watchlist sync — pass the previous response's synced_at back in.
# Removals are not represented in incremental results: run a full sync
# (no `since`) periodically to reconcile deletions.
delta = client.watchlist.list(since=last_synced_at)
last_synced_at = delta["syncedAt"]
client.banlists.get(list_id)              # custom banlist detail (ObjectId or exact name)
client.banlists.export(list_id, "csv")    # export as list of dicts, or raw CSV text
client.guilds.get_settings(guild_id)      # guild node configuration

# Age checks — the read-tier verification primitive
v = client.users.get_verification(user_id)  # {"isVerified", "dob", "age", "isAdult", "verifiedAt"}
client.verifications.get(request_id)        # poll a submission's review status

# Scam-link checks — per-link verdicts or free message scanning.
# Exact host or any subdomain of a listed domain counts as blocked.
client.scam_domains.check(["https://evil.com/x", "discord.com"])
client.scam_domains.check(text=message_content)  # hosts extracted server-side
```

### Community write endpoints (write + admin keys)

```python
# Reports & appeals (both return an accessToken for thread tracking)
client.reports.submit(target_user_id="...", reason="...", evidence=["https://..."])
client.appeals.submit(user_id="...", email="user@example.com", reason="...")

# Scam-link blocklist submissions — propagate network-wide within ~60s, max 50 per call
client.scam_domains.submit(
    ["fake-steam-login.com", "https://phish-example.net/claim"],
    reason="Phishing campaign",
)

# Reputation — either a delta or a single vouch/flag rating
client.users.adjust_reputation("123...", delta=-5, reason="Spam")
client.users.adjust_reputation("123...", rating=-1, rater_id="my-bot")

# Age verification submission — the user is emailed once staff decide
client.verifications.submit(
    "123...",
    id_photo=base64_str,
    face_photo=base64_str,
    dob="1999-05-15",            # str, date, or datetime
    email="member@example.com",  # required — receives the outcome notification
    username="CoolMember",       # optional
)
```

### Enforcement endpoints (admin keys only)

These require a staff-issued `admin` key — a `write` key receives `403` with `requiredScope: "admin"`.
Enforcement is **asynchronous**: bans are recorded instantly and cross-platform enforcement (all linked Discord guilds + VRChat groups) is queued and processed in the background — responses return `enforcementQueued: True`.

```python
# Global bans
client.bans.create(
    "888777666555444333",
    "Raid coordination",
    vrchat_user_id="usr_a1b2c3d4-...",   # optional
    evidence=["https://example.com/proof.png"],
)
client.bans.lift("888777666555444333", "Appeal approved")

# Custom banlists — entry_type is 'discord' or 'vrchat'
client.banlists.add_entry("my-list", "discord", "123...", reason="...")
client.banlists.remove_entry("my-list", "target-or-entry-id")

# Guild nodes — settings is a plain dict (allowlisted keys only server-side)
client.guilds.update_settings("guild-id", {"autoBanEnabled": True, "logChannelId": "..."})
client.guilds.sync_bans("guild-id")
```

### AI evidence analysis (premium keys)

Keys marked **premium** by BeSafe staff can drop entire raw evidence dumps — chat
logs, moderator notes, drive links, profile links — and receive a structured case
file: every Discord/VRChat identifier classified by role, a catalog of the evidence
links, a plain-language ban reason ready for `bans.create()`, and a completeness
verdict. A non-premium key receives `403`; `503` means Gemini is not configured on
the network. Expect 10–90 seconds per call (the SDK uses an extended timeout).

Evidence links are **opened server-side and indexed**: Google Drive folders are
listed, Google Docs/Sheets exported to text, individual Drive files downloaded,
web pages stripped to readable text, and images passed to the AI as visual input
it can actually read. Identifiers discovered *inside* opened documents validate
exactly like the dump itself. The `linkFetch` response field reports per-link
outcomes — private or expired links are surfaced honestly in `missingInfo` —
so share links publicly ("anyone with the link") for best results.

```python
result = client.evidence.analyze(
    content="Mod report 12/28: user CoolDude (discord 123456789012345678) ...",  # up to 150k chars
    links=["https://drive.google.com/drive/folders/1abc"],                      # optional, max 50
    context="Reported by two independent servers",                              # optional
    subject_hint="CoolDude",                                                    # optional
)

a = result["analysis"]
print(a["complete"], a["missingInfo"])      # is the case actionable? what is missing?
print(a["reason"])                           # plain-language ban reason
print(a["primarySubject"])                   # { displayName, discordId, vrchatUserId }
print(a["discordAccounts"], a["vrchatAccounts"])  # every id, classified by role
print(a["evidence"])                         # cataloged evidence links

# Straight into enforcement when staff approve:
if a["complete"] and a["primarySubject"]["discordId"]:
    client.bans.create(
        a["primarySubject"]["discordId"],
        a["reason"],
        vrchat_user_ids=[v["id"] for v in a["vrchatAccounts"] if v["role"] in ("primary", "alt")],
        evidence=[e["url"] for e in a["evidence"]],
    )
```

### Applying for a key programmatically (no key required)

```python
application = besafe.Client.apply_for_key(
    project_name="Guardian Bot",
    contact_email="dev@example.com",
    intended_use="Auto-moderation join gates for 40 servers",
    tier="read",
)

# Later, check status (works without an API key):
client = besafe.Client()
status = client.keys.status(email="dev@example.com")
# or: client.keys.status(request_id=application["requestId"])
```

## Error handling

```python
import besafe
from besafe import BeSafeApiError, BeSafeNetworkError

try:
    client.users.get("123")
except BeSafeApiError as err:
    # Server responded with an error status
    print(err.status_code, err.response_body)
    # 401 = missing key, 403 = invalid/revoked key or insufficient scope
except BeSafeNetworkError as err:
    # Request never reached the API
    print("Network failure:", err)
```

## Full type support

All response types are exported as TypedDicts:

```python
from besafe.types import (
    UserProfile, QuickCheckResult, WatchlistEntry, Banlist,
    GuildSettings, KeyTier,
)
```

## Notes

- Python 3.9+, single dependency (`httpx`), works in any framework
- Anywhere a VRChat user ID is accepted you may pass a full profile link (`https://vrchat.com/home/user/usr_...`) — the API resolves it to the bare `usr_` id automatically.
- **Never embed a write- or admin-scope key in client-side/distributed code.** Admin keys grant real enforcement power across the network.
- All key tiers are rate-limit free for legitimate use; abuse leads to revocation.
