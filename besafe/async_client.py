"""Asynchronous BeSafe Network API client — the right choice for discord.py
bots and other asyncio applications.

Mirrors :class:`besafe.Client` exactly; every method is a coroutine.
"""

from datetime import date, datetime
from typing import Any, Dict, List, Optional, Union

import httpx

from .client import DEFAULT_BASE_URL, _clean, _iso_dob, _iso_dt, _q
from .errors import BeSafeApiError, BeSafeNetworkError
from .types import (
    AppealResponse,
    Banlist,
    BanlistEntryResponse,
    BanlistExportItem,
    BanlistRemoveResponse,
    BanResponse,
    LinkAccountsResponse,
    ScamDomainCheckResponse,
    ScamDomainSubmitResponse,
    BatchCheckResponse,
    EvidenceAnalyzeResponse,
    GuildSettings,
    GuildSettingsResponse,
    KeyApplicationResponse,
    KeyStatusResponse,
    KeyTier,
    LookupResponse,
    QuickCheckResult,
    ReportResponse,
    ReputationResponse,
    SyncBansResponse,
    UserProfile,
    UserVerificationStatus,
    VerificationResponse,
    VerificationStatus,
    WatchlistResponse,
    WatchlistSeverity,
)


class _BaseNamespace:
    def __init__(self, client: "AsyncClient") -> None:
        self._client = client


class AsyncUsersNamespace(_BaseNamespace):
    """User safety intelligence and reputation."""

    async def get(self, user_id: str) -> UserProfile:
        """Full safety profile: trust index, threat level, reputation, ban state, linked accounts."""
        return await self._client._request("GET", f"/users/{_q(user_id)}")

    async def check(self, user_id: str) -> QuickCheckResult:
        """Lightweight boolean threat check — fast, safe for join gates at high frequency."""
        return await self._client._request("GET", f"/users/{_q(user_id)}/check")

    async def check_batch(self, user_ids: List[str]) -> BatchCheckResponse:
        """Batch threat check - up to 100 exact Discord/VRChat IDs in one round trip.

        Built for member-list scanning; use get()/check() for fuzzy single lookups."""
        return await self._client._request("POST", "/users/check-batch", body={"userIds": user_ids})

    async def get_verification(self, user_id: str) -> UserVerificationStatus:
        """Age verification status for a user - any key tier, including read-only.

        ``dob``/``age`` are populated whenever a date of birth is on file;
        ``isVerified`` tells you whether staff have confirmed it."""
        return await self._client._request("GET", f"/users/{_q(user_id)}/verification")

    async def adjust_reputation(
        self,
        user_id: str,
        *,
        delta: Optional[int] = None,
        rating: Optional[int] = None,
        rater_id: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> ReputationResponse:
        """Adjust a user's reputation score. Requires a read/write or admin key.

        Provide either ``delta`` (clamped server-side to ±50) or a single
        ``rating`` of 1 (vouch) / -1 (flag) together with ``rater_id``.
        """
        body = _clean({"delta": delta, "rating": rating, "raterId": rater_id, "reason": reason})
        return await self._client._request("POST", f"/users/{_q(user_id)}/reputation", body=body)


class AsyncBansNamespace(_BaseNamespace):
    """Global enforcement. Requires an admin key."""

    async def create(
        self,
        user_id: str,
        reason: str,
        *,
        vrchat_user_id: Optional[str] = None,
        vrchat_user_ids: Optional[List[str]] = None,
        discord_ids: Optional[List[str]] = None,
        evidence: Optional[List[str]] = None,
    ) -> BanResponse:
        """Issue a global ban. Recorded instantly; cross-platform enforcement
        (all linked Discord guilds + VRChat groups) is queued and processed in
        the background. Requires an admin key.

        vrchat_user_ids / discord_ids link additional accounts into the
        ban case — every linked account is enforced and lifted together."""
        body = _clean({
            "userId": user_id,
            "reason": reason,
            "vrchatUserId": vrchat_user_id,
            "vrchatUserIds": vrchat_user_ids,
            "discordIds": discord_ids,
            "evidence": evidence,
        })
        return await self._client._request("POST", "/bans", body=body)

    async def link_accounts(
        self,
        user_id: str,
        *,
        discord_ids: Optional[List[str]] = None,
        vrchat_user_ids: Optional[List[str]] = None,
    ) -> LinkAccountsResponse:
        """Link additional Discord/VRChat accounts to a user's existing ban case.
        Enforcement is queued per newly-linked account only — already-banned
        accounts are never re-notified. Requires an admin key."""
        body = _clean({"discordIds": discord_ids, "vrchatUserIds": vrchat_user_ids})
        return await self._client._request("POST", f"/bans/{_q(user_id)}/accounts", body=body)

    async def lift(self, user_id: str, reason: Optional[str] = None) -> BanResponse:
        """Lift a global ban (lifts the whole ban case when one exists). Requires an admin key."""
        body = {"reason": reason} if reason else None
        return await self._client._request("DELETE", f"/bans/{_q(user_id)}", body=body)


class AsyncScamDomainsNamespace(_BaseNamespace):
    """Network scam-link blocklist submissions. Requires a write or admin key."""

    async def submit(
        self,
        domains: List[str],
        *,
        reason: Optional[str] = None,
    ) -> ScamDomainSubmitResponse:
        """Submit scam/phishing domains to the network blocklist — up to 50 per call.
        Entries propagate to every protected guild within ~60 seconds. Domains are
        normalized server-side (protocol/www/paths stripped); high-value legitimate
        platform apexes are refuse-listed and come back in ``rejected``."""
        body = _clean({"domains": domains, "reason": reason})
        return await self._client._request("POST", "/scam-domains", body=body)

    async def check(
        self,
        links: Optional[List[str]] = None,
        *,
        text: Optional[str] = None,
    ) -> ScamDomainCheckResponse:
        """Check links against the network scam blocklist — exact or subdomain
        matches count as blocked, mirroring enforcement. Pass ``links`` for
        per-entry verdicts or ``text`` for free message scanning (hostnames are
        extracted server-side, only blocked matches returned). Any key tier."""
        body = _clean({"links": links, "text": text})
        return await self._client._request("POST", "/scam-domains/check", body=body)


class AsyncReportsNamespace(_BaseNamespace):
    async def submit(
        self,
        target_user_id: str,
        reason: str,
        *,
        reporter_user_id: Optional[str] = None,
        evidence: Optional[List[str]] = None,
    ) -> ReportResponse:
        """Submit a safety report for moderator review. Requires a read/write or admin key.

        The response includes an ``accessToken`` that can track the report thread.
        """
        body = _clean({
            "targetUserId": target_user_id,
            "reason": reason,
            "reporterUserId": reporter_user_id,
            "evidence": evidence,
        })
        return await self._client._request("POST", "/reports", body=body)


class AsyncAppealsNamespace(_BaseNamespace):
    async def submit(self, user_id: str, email: str, reason: str) -> AppealResponse:
        """Submit a ban appeal for administrative review. Requires a read/write or admin key.

        The response includes an ``accessToken`` that can track the appeal thread.
        """
        return await self._client._request("POST", "/appeals", body={"userId": user_id, "email": email, "reason": reason})


class AsyncVerificationsNamespace(_BaseNamespace):
    async def submit(
        self,
        user_id: str,
        id_photo: str,
        face_photo: str,
        dob: Union[str, date, datetime],
        email: str,
        *,
        username: Optional[str] = None,
    ) -> VerificationResponse:
        """Submit an age verification request (base64 ID document + face photo).

        Requires a read/write or admin key. ``email`` is required — the user is
        notified at that address once staff approve or reject the request.
        Poll :meth:`get` with the returned ``requestId`` if you also need the
        decision programmatically."""
        body = _clean({
            "userId": user_id,
            "idPhoto": id_photo,
            "facePhoto": face_photo,
            "dob": _iso_dob(dob),
            "email": email,
            "username": username,
        })
        return await self._client._request("POST", "/verifications", body=body)

    async def get(self, request_id: str) -> VerificationStatus:
        """Check the status of a submitted verification request. Any key tier.

        ``dob`` is present only once approved - never for pending/rejected requests."""
        return await self._client._request("GET", f"/verifications/{_q(request_id)}")


class AsyncWatchlistNamespace(_BaseNamespace):
    async def list(
        self,
        *,
        limit: Optional[int] = None,
        severity: Optional[WatchlistSeverity] = None,
        since: Union[str, datetime, None] = None,
    ) -> WatchlistResponse:
        """Dangerous persons watchlist feed. Optionally filter by severity and limit.

        Pass ``since`` (the previous response's ``syncedAt``) for incremental sync -
        removals never appear incrementally, so full-sync periodically."""
        query = _clean({"limit": limit, "severity": severity, "since": _iso_dt(since) if since else None})
        return await self._client._request("GET", "/watchlist", query=query)


class AsyncBanlistsNamespace(_BaseNamespace):
    """Custom banlist reads (any key) and writes (admin key)."""

    async def get(self, list_id: str) -> Banlist:
        """Fetch a custom banlist with all entries (accepts ObjectId or exact name)."""
        return await self._client._request("GET", f"/banlists/{_q(list_id)}")

    async def export(self, list_id: str, format: str = "json") -> Union[List[BanlistExportItem], str]:
        """Export all entries of a custom banlist as a JSON array (pass ``'csv'`` for raw CSV text)."""
        return await self._client._request("GET", f"/banlists/{_q(list_id)}/export", query={"format": format}, raw_text=(format == "csv"))

    async def add_entry(
        self,
        list_id: str,
        entry_type: str,
        target_id: str,
        reason: Optional[str] = None,
    ) -> BanlistEntryResponse:
        """Add a subject to a custom banlist. Enforcement across linked guilds and
        VRChat groups is queued in the background. Requires an admin key.

        ``entry_type`` is ``'discord'`` or ``'vrchat'``.
        """
        body = _clean({"type": entry_type, "targetId": target_id, "reason": reason})
        return await self._client._request("POST", f"/banlists/{_q(list_id)}/entries", body=body)

    async def remove_entry(self, list_id: str, target_id: str) -> BanlistRemoveResponse:
        """Remove a subject from a custom banlist by entry id or target id. Requires an admin key."""
        return await self._client._request("DELETE", f"/banlists/{_q(list_id)}/entries/{_q(target_id)}")


class AsyncGuildsNamespace(_BaseNamespace):
    """Connected guild node configuration. Writes require an admin key."""

    async def get_settings(self, guild_id: str) -> GuildSettingsResponse:
        """Retrieve enforcement configuration of a connected guild node."""
        return await self._client._request("GET", f"/guilds/{_q(guild_id)}/settings")

    async def update_settings(
        self,
        guild_id: str,
        settings: GuildSettings,
        name: Optional[str] = None,
    ) -> GuildSettingsResponse:
        """Update guild node settings (allowlisted keys only — unknown keys are
        ignored server-side). Requires an admin key."""
        body = _clean({"settings": dict(settings), "name": name})
        return await self._client._request("PUT", f"/guilds/{_q(guild_id)}/settings", body=body)

    async def sync_bans(self, guild_id: str) -> SyncBansResponse:
        """Re-enforce every globally banned subject into this guild (runs in the
        background; the response returns immediately). Requires an admin key."""
        return await self._client._request("POST", f"/guilds/{_q(guild_id)}/sync-bans")


class AsyncEvidenceNamespace(_BaseNamespace):
    """AI evidence analysis — premium keys only."""

    async def analyze(
        self,
        *,
        content: Optional[str] = None,
        links: Optional[List[str]] = None,
        context: Optional[str] = None,
        subject_hint: Optional[str] = None,
    ) -> EvidenceAnalyzeResponse:
        """Analyze a raw evidence dump with AI — premium keys only.

        Drop chat logs, moderator notes, drive links, profile links and
        freeform text; get back a structured case file: every Discord/VRChat
        identifier classified by role, a catalog of the evidence links, a
        plain-language ban reason ready for ``bans.create()``, and a
        completeness verdict listing what information is still missing.

        ``content`` is the evidence text dump (max 150,000 chars); provide it
        and/or ``links`` (max 50 evidence URLs). ``context`` adds optional
        background instructions, ``subject_hint`` names the primary suspect.

        Analysis is a paid AI inference over a large document — expect 10-90
        seconds, hence the extended 120s timeout. Raises BeSafeApiError with
        status 403 when the key is not premium, or 503 when Gemini is not
        configured on the network."""
        body = _clean({
            "content": content,
            "links": links,
            "context": context,
            "subjectHint": subject_hint,
        })
        return await self._client._request("POST", "/evidence/analyze", body=body, timeout=120.0)


class AsyncKeysNamespace(_BaseNamespace):
    """Key application endpoints — no existing key required."""

    async def apply(
        self,
        project_name: str,
        contact_email: str,
        intended_use: str,
        tier: KeyTier,
        *,
        owner_discord_id: Optional[str] = None,
        server_count: Optional[int] = None,
    ) -> KeyApplicationResponse:
        """Apply for a Developer API key. Applications are reviewed by staff and
        approved keys are emailed out. ``tier`` is ``'read'`` or ``'write'``
        (admin keys are issued directly by staff, never through applications)."""
        body = _clean({
            "projectName": project_name,
            "contactEmail": contact_email,
            "intendedUse": intended_use,
            "tier": tier,
            "ownerDiscordId": owner_discord_id,
            "serverCount": server_count,
        })
        return await self._client._request("POST", "/keys/apply", body=body)

    async def status(
        self,
        *,
        email: Optional[str] = None,
        request_id: Optional[str] = None,
    ) -> KeyStatusResponse:
        """Check application status by email or request id. No key required."""
        query = _clean({"email": email, "requestId": request_id})
        return await self._client._request("GET", "/keys/status", query=query)


class AsyncClient:
    """Asynchronous client for the BeSafe Network Developer API v2.

    Args:
        api_key: Your BeSafe Developer API key (``bs_...``). Required for
            everything except key application/status endpoints.
        base_url: API origin. Defaults to ``https://besafe-network.com``.
        timeout: Request timeout in seconds. Defaults to 15.
        http_client: Bring-your-own ``httpx.AsyncClient`` (advanced).

    Example:
        >>> import besafe
        >>> client = besafe.AsyncClient(api_key="bs_your_key")
        >>> check = await client.users.check("123456789012345678")
        >>> if check["isThreat"]:
        ...     print("Threat:", check["threatLevel"])
    """

    users: AsyncUsersNamespace
    bans: AsyncBansNamespace
    reports: AsyncReportsNamespace
    appeals: AsyncAppealsNamespace
    verifications: AsyncVerificationsNamespace
    watchlist: AsyncWatchlistNamespace
    banlists: AsyncBanlistsNamespace
    guilds: AsyncGuildsNamespace
    keys: AsyncKeysNamespace
    evidence: AsyncEvidenceNamespace

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 15.0,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self._base_url = base_url.rstrip("/") + "/api/v2"
        headers = {"x-api-key": api_key} if api_key else {}
        self._http = http_client or httpx.AsyncClient(
            base_url=self._base_url,
            timeout=timeout,
            headers=headers,
        )
        self._owns_http = http_client is None

        self.users = AsyncUsersNamespace(self)
        self.bans = AsyncBansNamespace(self)
        self.scam_domains = AsyncScamDomainsNamespace(self)
        self.reports = AsyncReportsNamespace(self)
        self.appeals = AsyncAppealsNamespace(self)
        self.verifications = AsyncVerificationsNamespace(self)
        self.watchlist = AsyncWatchlistNamespace(self)
        self.banlists = AsyncBanlistsNamespace(self)
        self.guilds = AsyncGuildsNamespace(self)
        self.keys = AsyncKeysNamespace(self)
        self.evidence = AsyncEvidenceNamespace(self)

    async def lookup(self, query: str) -> LookupResponse:
        """Cross-platform search by Discord/VRChat ID or username fragment."""
        return await self._request("GET", "/lookup", query={"q": query})

    async def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        query: Optional[Dict[str, Any]] = None,
        raw_text: bool = False,
        timeout: Optional[float] = None,
    ) -> Any:
        try:
            # timeout=None means "disable timeouts" in httpx, not "use the
            # client default" — only pass it through when actually set.
            kwargs: Dict[str, Any] = {"json": body, "params": query}
            if timeout is not None:
                kwargs["timeout"] = timeout
            response = await self._http.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise BeSafeNetworkError(str(exc)) from exc

        if 200 <= response.status_code < 300:
            if raw_text:
                return response.text
            try:
                return response.json()
            except ValueError:
                return response.text

        try:
            error_body: Any = response.json()
        except ValueError:
            error_body = response.text
        raise BeSafeApiError(response.status_code, error_body, f"{method} {path}")

    async def close(self) -> None:
        """Close the underlying HTTP connection pool."""
        if self._owns_http:
            await self._http.aclose()

    async def __aenter__(self) -> "AsyncClient":
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.close()

    @classmethod
    async def apply_for_key(
        cls,
        project_name: str,
        contact_email: str,
        intended_use: str,
        tier: KeyTier,
        *,
        owner_discord_id: Optional[str] = None,
        server_count: Optional[int] = None,
        base_url: str = DEFAULT_BASE_URL,
    ) -> KeyApplicationResponse:
        """Apply for a Developer API key without constructing a keyed client.

        Applications are reviewed by staff and approved keys are emailed out.
        """
        async with cls(base_url=base_url) as client:
            return await client.keys.apply(
                project_name,
                contact_email,
                intended_use,
                tier,
                owner_discord_id=owner_discord_id,
                server_count=server_count,
            )


__all__ = ["AsyncClient"]
