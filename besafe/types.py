"""Response types for the BeSafe Network Developer API v2.

All types are :class:`typing.TypedDict` instances — at runtime they are plain
dicts exactly as returned by the API, with no transformation applied.
"""

from typing import Any, List, Literal, Optional

try:
    from typing import TypedDict
except ImportError:  # pragma: no cover - Python < 3.8 fallback, unused in practice
    from typing_extensions import TypedDict  # type: ignore

TrustIndex = str  # 'BLACKLISTED' | 'CAUTION' | 'TRUSTED' | 'ALL CLEAR' | ...
ThreatLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
KeyTier = Literal["read", "write", "admin"]
Platform = Literal["discord", "vrchat"]
WatchlistSeverity = Literal["CRITICAL", "HIGH", "MEDIUM"]


class VRChatAccountRef(TypedDict, total=False):
    vrchatUserId: str
    vrchatUsername: str
    isPrimary: bool


class DiscordAccountRef(TypedDict, total=False):
    discordId: str
    username: str
    isPrimary: bool


class BanCaseSummary(TypedDict, total=False):
    caseNumber: str
    title: str
    severity: str
    status: str
    evidenceCount: int


class ReputationBreakdown(TypedDict, total=False):
    score: int
    vouchCount: int
    negativeCount: int
    warningsCount: int
    isTrusted: bool


class BanInfo(TypedDict, total=False):
    isBanned: bool
    reason: Optional[str]
    severity: Optional[str]
    bannedBy: Optional[str]
    bannedAt: Optional[str]
    evidence: List[str]
    case: Optional[BanCaseSummary]


class UserFlags(TypedDict, total=False):
    isDangerous: bool
    isThreat: bool
    isSuspicious: bool
    isTrusted: bool
    isVerified: bool
    isAdult: bool


class UserProfile(TypedDict, total=False):
    found: bool
    id: Optional[str]
    username: str
    displayName: str
    avatarUrl: Optional[str]
    trustIndex: TrustIndex
    threatLevel: ThreatLevel
    reputation: ReputationBreakdown
    ban: BanInfo
    flags: UserFlags
    unbanHistory: List[Any]
    vrchatAccounts: List[VRChatAccountRef]
    discordAccounts: List[DiscordAccountRef]
    watchlistUrl: Optional[str]
    message: str


class QuickCheckResult(TypedDict, total=False):
    found: bool
    id: str
    isBanned: bool
    isThreat: bool
    isDangerous: bool
    isTrusted: bool
    isVerified: bool
    trustIndex: TrustIndex
    threatLevel: ThreatLevel
    reputationScore: int
    banReason: Optional[str]
    caseNumber: Optional[str]


class LookupResult(TypedDict, total=False):
    platform: Platform
    discordId: Optional[str]
    tag: Optional[str]
    vrchatUserId: Optional[str]
    vrchatUsername: Optional[str]
    isBanned: bool
    isDangerous: bool
    reputation: int
    isVerified: bool


class LookupResponse(TypedDict, total=False):
    count: int
    results: List[LookupResult]


class WatchlistDiscordAccount(TypedDict, total=False):
    discordId: str
    username: str


class WatchlistVRChatAccount(TypedDict, total=False):
    vrchatUserId: str
    vrchatUsername: str


class WatchlistEntry(TypedDict, total=False):
    caseNumber: Optional[str]
    id: str
    displayName: str
    avatarUrl: Optional[str]
    reason: Optional[str]
    severity: str
    trustIndex: TrustIndex
    isBanned: bool
    status: str
    evidenceCount: int
    discordAccounts: List[WatchlistDiscordAccount]
    vrchatAccounts: List[WatchlistVRChatAccount]
    addedAt: str
    updatedAt: str


class WatchlistResponse(TypedDict, total=False):
    count: int
    incremental: bool  # True when since filtered this to changes only
    syncedAt: str  # pass back as since= on the next poll for incremental sync
    results: List[WatchlistEntry]


class LinkedAccountCounts(TypedDict, total=False):
    discord: int
    vrchat: int


class BanResponse(TypedDict, total=False):
    success: bool
    banned: bool
    unbanned: bool
    userId: str
    enforcementQueued: bool
    caseNumber: Optional[str]
    linkedAccounts: LinkedAccountCounts
    message: str


class ScamDomainRejection(TypedDict, total=False):
    input: str
    error: str


class ScamDomainCheckResult(TypedDict, total=False):
    input: str
    domain: str
    isBlocked: bool
    matchedDomain: Optional[str]
    matchType: Optional[str]
    reason: Optional[str]
    since: Optional[str]
    error: str


class ScamDomainCheckResponse(TypedDict, total=False):
    mode: str
    blockedCount: int
    count: int
    results: List[ScamDomainCheckResult]
    isBlocked: bool
    hostsScanned: int
    blocked: List[ScamDomainCheckResult]


class ScamDomainSubmitResponse(TypedDict, total=False):
    success: bool
    submitted: int
    duplicates: int
    rejected: List[ScamDomainRejection]
    domains: List[str]
    message: str


class LinkAccountsResponse(TypedDict, total=False):
    success: bool
    caseNumber: str
    linkedAccounts: LinkedAccountCounts
    enforcementQueued: bool
    message: str


class ReportResponse(TypedDict, total=False):
    success: bool
    reportId: str
    accessToken: str


class AppealResponse(TypedDict, total=False):
    success: bool
    appealId: str
    accessToken: str


class ReputationResponse(TypedDict, total=False):
    success: bool
    userId: str
    previousScore: int
    newScore: int
    trustIndex: TrustIndex


class VerificationResponse(TypedDict, total=False):
    success: bool
    requestId: str
    status: str
    message: str


class VerificationStatus(TypedDict, total=False):
    """Status of a submitted verification request."""

    requestId: str
    userId: str
    status: str  # "pending" | "approved" | "rejected"
    isVerified: bool
    dob: str  # present only once approved
    submittedAt: str
    reviewedAt: Optional[str]


class BatchCheckResult(TypedDict, total=False):
    """One entry of a batch threat check."""

    input: str  # the ID exactly as passed in the request
    found: bool
    id: str
    isBanned: bool
    isThreat: bool
    isDangerous: bool
    isTrusted: bool
    isVerified: bool
    trustIndex: str
    threatLevel: str
    reputationScore: int
    banReason: Optional[str]
    caseNumber: Optional[str]


class BatchCheckResponse(TypedDict, total=False):
    count: int
    results: List[BatchCheckResult]


class UserVerificationStatus(TypedDict, total=False):
    """Age verification status for a user (the read-tier age check)."""

    userId: str
    isVerified: bool  # whether staff have confirmed the dob
    dob: Optional[str]  # ISO date - present whenever a dob is on file
    age: Optional[int]  # exact age in whole years
    isAdult: bool
    verifiedAt: Optional[str]


class BanlistEntry(TypedDict, total=False):
    id: str
    type: Platform
    targetId: str
    reason: str
    addedAt: str


class Banlist(TypedDict, total=False):
    listId: str
    name: str
    entryCount: int
    entries: List[BanlistEntry]


class BanlistExportItem(TypedDict, total=False):
    type: Platform
    id: str
    reason: str
    addedAt: str


class BanlistEntryResponse(TypedDict, total=False):
    success: bool
    entryId: str
    listId: str
    enforcementQueued: bool


class BanlistRemoveResponse(TypedDict, total=False):
    success: bool
    deleted: bool
    targetId: str
    enforcementQueued: bool


class PublicListing(TypedDict, total=False):
    isListed: bool
    description: str
    category: str


class GuildSettings(TypedDict, total=False):
    autoBanEnabled: bool
    autoUnbanDiscordEnabled: bool
    autoUnbanVRChatEnabled: bool
    vrchatBotEnabled: bool
    vrchatGroupId: str
    vrchatAutoBanEnabled: bool
    vrchatMutualsCheckEnabled: bool
    vrchatMutualsCheckChannelId: str
    staffChannelId: str
    staffRoleId: str
    logChannelId: str
    verificationEnabled: bool
    verificationRoleId: str
    ageRoleEnabled: bool
    ageRoleId: str
    autoAssignAgeRole: bool
    disableAgeVerifyCommand: bool
    autoBanThreshold: int
    warningThreshold: int
    tempBanDuration: int
    customBanlistId: str
    banlistSelectionMode: Literal["global", "custom", "both"]
    # Security suite — see the dashboard security section for what each does
    minAccountAgeDays: int
    altAccountAction: Literal["alert", "quarantine", "kick"]
    quarantineRoleId: str
    raidDetectionEnabled: bool
    raidJoinThreshold: int
    raidJoinWindowSeconds: int
    raidAction: Literal["lockdown", "alert"]
    raidKickNewMembers: bool
    raidLockdownMinutes: int
    scamLinkProtectionEnabled: bool
    scamLinkAction: Literal["delete", "timeout", "kick"]
    modmailEnabled: bool
    modmailChannelId: str
    antiNukeEnabled: bool
    antiNukeAction: Literal["alert", "strip"]
    antiNukeThreshold: int
    antiNukeWindowSeconds: int
    vrchatAutoAcceptJoinRequests: bool
    vrchatAutoAcceptRequireVerified: bool
    securityDigestEnabled: bool
    publicListing: PublicListing


class GuildSettingsResponse(TypedDict, total=False):
    guildId: str
    name: str
    settings: GuildSettings
    success: bool


class SyncBansResponse(TypedDict, total=False):
    success: bool
    guildId: str
    syncQueued: bool
    targetsEnforced: int
    syncedAt: str


class KeyApplicationResponse(TypedDict, total=False):
    success: bool
    requestId: str
    status: str
    tier: KeyTier
    message: str


class KeyApplicationStatus(TypedDict, total=False):
    requestId: str
    botName: str
    botId: str
    serverCount: int
    developerEmail: str
    status: Literal["pending", "approved", "rejected"]
    tier: KeyTier
    createdAt: str


class IssuedKeyInfo(TypedDict, total=False):
    botName: str
    botId: str
    scope: KeyTier
    isRevoked: bool
    createdAt: str
    lastUsedAt: Optional[str]


class KeyStatusResponse(TypedDict, total=False):
    success: bool
    count: int
    applications: List[KeyApplicationStatus]
    issuedKeysCount: int
    issuedKeys: List[IssuedKeyInfo]
# ---------------------------------------------------------------------------
# AI Evidence Analysis (premium endpoints)
# ---------------------------------------------------------------------------

EvidenceAccountRole = Literal["primary", "alt", "associate", "victim", "witness", "unknown"]
EvidenceItemType = Literal["drive", "image", "video", "document", "screenshot", "chat-log", "profile", "other"]


class EvidenceDiscordAccount(TypedDict, total=False):
    id: str
    username: str
    role: EvidenceAccountRole
    profileUrl: str
    #: 'verbatim' — id literally appears in input/fetched content
    #: (regex-verified). 'image' — AI-transcribed from a screenshot,
    #: format-valid but not machine-verifiable.
    provenance: str


class EvidenceVRChatAccount(TypedDict, total=False):
    id: str
    username: str
    role: EvidenceAccountRole
    profileUrl: str
    provenance: str


class EvidenceItem(TypedDict, total=False):
    url: str
    type: EvidenceItemType
    description: str


class EvidencePrimarySubject(TypedDict, total=False):
    displayName: str
    discordId: str
    vrchatUserId: str


class EvidenceCounts(TypedDict, total=False):
    discordAccounts: int
    vrchatAccounts: int
    evidenceLinks: int
    unclassifiedDiscordIds: int


class EvidenceAnalysis(TypedDict, total=False):
    """Structured case file returned by the AI evidence analyzer.

    ``reason`` is plain language and ready to pass to ``bans.create()``.
    ``complete`` is True only when an offender identifier, evidence, and a
    coherent offense picture are all present — ``missingInfo`` lists exactly
    what is still needed otherwise."""

    complete: bool
    missingInfo: List[str]
    reason: str
    summary: str
    offenses: List[str]
    severityRecommendation: Literal["permanent", "temporary", "watch", "insufficient-evidence"]
    confidence: Literal["high", "medium", "low"]
    primarySubject: EvidencePrimarySubject
    discordAccounts: List[EvidenceDiscordAccount]
    vrchatAccounts: List[EvidenceVRChatAccount]
    #: Snowflakes found in the dump the AI did not classify as user accounts
    #: (message/channel ids from chat-log exports). Listed for transparency —
    #: do NOT treat as offender accounts.
    unclassifiedDiscordIds: List[str]
    evidence: List[EvidenceItem]
    counts: EvidenceCounts


class LinkFetchNote(TypedDict, total=False):
    url: str
    ok: bool
    note: str


class LinkFetchSummary(TypedDict, total=False):
    """Server-side link indexing: which evidence URLs were opened and read."""

    opened: int
    images: int
    failed: int
    notes: List[LinkFetchNote]


class EvidenceAnalyzeResponse(TypedDict, total=False):
    success: bool
    analysis: EvidenceAnalysis
    model: str
    processingMs: int
    linkFetch: LinkFetchSummary


__all__ = [name for name in dir() if not name.startswith("_")]
