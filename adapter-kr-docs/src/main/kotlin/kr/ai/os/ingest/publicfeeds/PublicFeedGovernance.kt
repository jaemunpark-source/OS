package kr.ai.os.ingest.publicfeeds

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.ingest.TaintedPayload

/**
 * Canonical enumeration of all 13 dual-clean commercial-safe zero-key Korean public feeds
 * verified in B4-Expanded Sweep 3.
 */
enum class PublicFeedSourceId(val code: String) {
    B4_03("B4-03"),
    B4_07("B4-07"),
    C1_01("C1-01"),
    C1_02("C1-02"),
    C2_02("C2-02"),
    C4_01("C4-01"),
    C5_03("C5-03"),
    C6_03("C6-03"),
    S2_08("S2-08"),
    S3_01("S3-01"),
    S3_03("S3-03"),
    S3_05("S3-05"),
    S3_10("S3-10"),
}

enum class PublicLicenseClass {
    PUBLIC_DOMAIN_STATUTE_COPYRIGHT_ACT_ART7,
    KOGL_TYPE1_COMMERCIAL,
    OPEN_DATA_PORTAL_COMMERCIAL_SAFE,
    OSI_MIT,
    OSI_APACHE_2_0,
}

data class PublicFeedDescriptor(
    val sourceId: PublicFeedSourceId,
    val koreanName: String,
    val datasetOrEndpointIds: List<String>,
    val licenseClass: PublicLicenseClass,
    val zeroKeySupported: Boolean,
    val requiresPreIngestPiiSanitizer: Boolean,
    val allowedFormats: Set<String>,
    val corpusScopeNote: String,
    val exclusionNote: String,
)

/**
 * Commercial license & provenance wall for public corpus ingestion.
 * Hard-blocks non-commercial / restricted / unbadged sources (`SMBS`, `KRX`, `FSS`, `SMINFO`,
 * `BAI`, `smes.go.kr/pis`, `NOASSERTION`, and unbadged KISA PDFs) and gates `15081808` live API
 * behind a minted `data.go.kr` key.
 */
object BlockedFeedSourceGuard {
    private val BLOCKED_SOURCE_PATTERNS: List<Pair<String, Regex>> = listOf(
        "SMBS" to Regex("""(?<![A-Z0-9])SMBS(?![A-Z0-9])"""),
        "KRX" to Regex("""(?<![A-Z0-9])KRX(?![A-Z0-9])"""),
        "FSS" to Regex("""(?<![A-Z0-9])FSS(?![A-Z0-9])"""),
        "SMINFO" to Regex("""(?<![A-Z0-9])SMINFO(?![A-Z0-9])"""),
        "BAI" to Regex("""(?<![A-Z0-9])BAI(?![A-Z0-9])"""),
        "SMES.GO.KR/PIS" to Regex("""SMES\.GO\.KR/PIS"""),
        "NOASSERTION" to Regex("""(?<![A-Z0-9])NOASSERTION(?![A-Z0-9])"""),
    )

    private val BLOCKED_OSI_LICENSES = setOf(
        "NOASSERTION",
        "GPL",
        "LGPL",
        "AGPL",
        "EPL",
        "SSPL",
        "BSL",
        "PROPRIETARY",
        "UNKNOWN",
    )

    fun assertCommercialSafeSource(sourceIdentifier: String, provenanceUri: String = "") {
        val combined = "${sourceIdentifier.uppercase()} ${provenanceUri.uppercase()}"
        for ((label, rx) in BLOCKED_SOURCE_PATTERNS) {
            if (rx.containsMatchIn(combined)) {
                throw Layer0Error(
                    "ERR_FEED_LICENSE_BLOCKED",
                    "Commercial-unsafe source '$label' permanently blocked from public corpus loader ($sourceIdentifier)",
                )
            }
        }
    }

    fun assertPermissiveOsiLicense(repoFullName: String, spdxLicense: String) {
        assertCommercialSafeSource(repoFullName, spdxLicense)
        val norm = spdxLicense.trim().uppercase()
        if (norm in BLOCKED_OSI_LICENSES || (norm != "MIT" && norm != "APACHE-2.0")) {
            throw Layer0Error(
                "ERR_FEED_LICENSE_BLOCKED",
                "C6-03 requires MIT or Apache-2.0 only; rejected '$repoFullName' with license='$spdxLicense'",
            )
        }
    }

    fun assertNotUnbadgedKisaPdf(fileName: String, hasExplicitKoglType1Badge: Boolean) {
        val norm = CanonicalJson.normalizeNfc(fileName)
        val lower = norm.lowercase()
        val isKisa = lower.contains("kisa") || norm.contains("한국인터넷진흥원")
        if (isKisa && lower.endsWith(".pdf") && !hasExplicitKoglType1Badge) {
            throw Layer0Error(
                "ERR_FEED_LICENSE_BLOCKED",
                "S3-05 excludes unbadged KISA PDFs from commercial bundle: '$fileName'",
            )
        }
    }

    fun assertDataGoKrKeyMintedForLiveApi(datasetId: String, apiKey: String?) {
        if (datasetId == "15081808" && apiKey.isNullOrBlank()) {
            throw Layer0Error(
                "ERR_FEED_API_KEY_REQUIRED",
                "S3-01 live API dataset 15081808 requires a minted data.go.kr API key (use 15050748/15036323 for zero-key files)",
            )
        }
    }
}

/**
 * Authoritative registry of all 13 verified dual-clean commercial-safe zero-key Korean public feeds.
 */
object PublicFeedCatalog {
    val ALL_13_FEEDS: List<PublicFeedDescriptor> = listOf(
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.B4_03,
            koreanName = "국가법령정보센터 / OPEN LAW MCP 법령 및 별지서식",
            datasetOrEndpointIds = listOf("law.go.kr/lawmcp", "search_law", "get_law", "get_attached_form"),
            licenseClass = PublicLicenseClass.PUBLIC_DOMAIN_STATUTE_COPYRIGHT_ACT_ART7,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = false,
            allowedFormats = setOf("XML", "JSON", "HWPX", "HWP"),
            corpusScopeNote = "Statutes, enforcement decrees, and statutory attached forms via OPEN LAW MCP",
            exclusionNote = "Zero commercial third-party commentary",
        ),
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.B4_07,
            koreanName = "ALIO 공공기관 내부규정 (42,327건)",
            datasetOrEndpointIds = listOf("alio.go.kr/internal-rules", "42327-corpus"),
            licenseClass = PublicLicenseClass.KOGL_TYPE1_COMMERCIAL,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = false,
            allowedFormats = setOf("HWP", "JSON"),
            corpusScopeNote = "42,327 agency internal regulations (.hwp v5 + JSON metadata)",
            exclusionNote = "Reject encrypted/DRM .hwp fail-closed",
        ),
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.C1_01,
            koreanName = "서울열린데이터광장 업무추진비 (OA-22156 / odExpense)",
            datasetOrEndpointIds = listOf("OA-22156", "odExpense", "sample"),
            licenseClass = PublicLicenseClass.KOGL_TYPE1_COMMERCIAL,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = true,
            allowedFormats = setOf("JSON"),
            corpusScopeNote = "Zero-key sample JSON; optional free OA-22156 key for full dump",
            exclusionNote = "MANDATORY sanitizer: drop WRITER/TARGET_NM/TELNO and strip Korean officials' names from TITLE/EXEC_PURPOSE",
        ),
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.C1_02,
            koreanName = "공공데이터포털 기관별 업무추진비 (5개 데이터셋)",
            datasetOrEndpointIds = listOf("15090703", "15112240", "15067879", "15110987", "15110985"),
            licenseClass = PublicLicenseClass.OPEN_DATA_PORTAL_COMMERCIAL_SAFE,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = true,
            allowedFormats = setOf("CSV", "JSON"),
            corpusScopeNote = "5 verified data.go.kr institutional business-promotion expense datasets",
            exclusionNote = "MANDATORY name/phone stripping pre-ingestion",
        ),
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.C2_02,
            koreanName = "OPEN LAW MCP 대법원 판례 (search_precedent / get_precedent)",
            datasetOrEndpointIds = listOf("law.go.kr/lawmcp", "search_precedent", "get_precedent"),
            licenseClass = PublicLicenseClass.PUBLIC_DOMAIN_STATUTE_COPYRIGHT_ACT_ART7,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = false,
            allowedFormats = setOf("JSON", "XML"),
            corpusScopeNote = "Supreme Court tax/commercial/accounting precedents",
            exclusionNote = "Skip NTS stubs where 본문조회: 불가",
        ),
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.C4_01,
            koreanName = "공정거래위원회(FTC) 6개 표준계약 게시판 및 28개 업종 표준하도급계약서",
            datasetOrEndpointIds = listOf("ftc.go.kr/6-contract-boards", "atchmnflNo=54645"),
            licenseClass = PublicLicenseClass.KOGL_TYPE1_COMMERCIAL,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = false,
            allowedFormats = setOf("ZIP", "HWP"),
            corpusScopeNote = "6 FTC contract boards + 28 industry .hwp subcontracts in atchmnflNo=54645 ZIP",
            exclusionNote = "Enforce Zip-Slip & decompression bomb limits on ZIP container",
        ),
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.C5_03,
            koreanName = "국세청 공익법인 통계 (15121136, 15120892 CSV 전용)",
            datasetOrEndpointIds = listOf("15121136", "15120892"),
            licenseClass = PublicLicenseClass.OPEN_DATA_PORTAL_COMMERCIAL_SAFE,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = false,
            allowedFormats = setOf("CSV"),
            corpusScopeNote = "NTS public-interest corporation aggregate statistics CSVs ONLY",
            exclusionNote = "CSV ONLY; reject other formats or non-allowlisted IDs",
        ),
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.C6_03,
            koreanName = "OSI 허용 라이선스(MIT/Apache-2.0) GitHub 스키마 및 MCP 참조 저장소 9종",
            datasetOrEndpointIds = listOf("9-osi-mit-apache2-schema-mcp-repos"),
            licenseClass = PublicLicenseClass.OSI_APACHE_2_0,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = false,
            allowedFormats = setOf("JSON"),
            corpusScopeNote = "9 MIT/Apache-2.0 schema & MCP protocol reference descriptors for test parity only",
            exclusionNote = "100% Kotlin/JVM runtime; zero NOASSERTION or copyleft repos",
        ),
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.S2_08,
            koreanName = "광역자치단체 업무추진비 (4개 데이터셋, 8,193행 코퍼스)",
            datasetOrEndpointIds = listOf("15119865", "15104633", "15137260", "15130255"),
            licenseClass = PublicLicenseClass.OPEN_DATA_PORTAL_COMMERCIAL_SAFE,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = true,
            allowedFormats = setOf("CSV", "JSON"),
            corpusScopeNote = "4 provincial expense datasets (8,193 verified rows)",
            exclusionNote = "MANDATORY name/phone stripping pre-ingestion",
        ),
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.S3_01,
            koreanName = "국세청 기준·단순경비율 (15050748, 15036323 무인증 파일; 15081808 API 키 게이트)",
            datasetOrEndpointIds = listOf("15050748", "15036323", "15081808(API_KEY_GATED)"),
            licenseClass = PublicLicenseClass.OPEN_DATA_PORTAL_COMMERCIAL_SAFE,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = false,
            allowedFormats = setOf("XLSX", "HWPX"),
            corpusScopeNote = "Zero-login .xlsx/.hwpx expense ratio tables (15050748, 15036323); 15081808 live API gated behind minted key",
            exclusionNote = "PDF attachments refused under BT-02 DISABLED_VERIFIED; rates stored strictly as integer ScaledDecimal",
        ),
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.S3_03,
            koreanName = "고용노동부(MOEL) 최저임금 (15068774 CSV + 고시 HWPX)",
            datasetOrEndpointIds = listOf("15068774", "moel-min-wage-hwpx-notice"),
            licenseClass = PublicLicenseClass.KOGL_TYPE1_COMMERCIAL,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = false,
            allowedFormats = setOf("CSV", "HWPX"),
            corpusScopeNote = "Statutory minimum wage hourly/monthly rates ONLY",
            exclusionNote = "Zero worker PII permitted; fail closed if worker PII columns appear",
        ),
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.S3_05,
            koreanName = "과기정통부(MSIT) 전자문서법 안내서 (15105467) + lawmcp MST 236053 보존규칙",
            datasetOrEndpointIds = listOf("15105467", "lawmcp:MST:236053"),
            licenseClass = PublicLicenseClass.KOGL_TYPE1_COMMERCIAL,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = false,
            allowedFormats = setOf("JSON", "XML", "HWPX"),
            corpusScopeNote = "MSIT electronic document legal guide + statutory retention schedule (MST 236053)",
            exclusionNote = "Exclude unbadged KISA PDFs from commercial bundle",
        ),
        PublicFeedDescriptor(
            sourceId = PublicFeedSourceId.S3_10,
            koreanName = "OPEN LAW MCP 지방세 조례 (get_ordinance) 및 행정규칙 체계 (get_law_hierarchy + admRulLsInfoP.do)",
            datasetOrEndpointIds = listOf("law.go.kr/lawmcp", "get_ordinance", "get_law_hierarchy", "LSW/admRulLsInfoP.do"),
            licenseClass = PublicLicenseClass.PUBLIC_DOMAIN_STATUTE_COPYRIGHT_ACT_ART7,
            zeroKeySupported = true,
            requiresPreIngestPiiSanitizer = false,
            allowedFormats = setOf("JSON", "XML"),
            corpusScopeNote = "Municipal tax ordinances and administrative rule statutory hierarchy",
            exclusionNote = "Enforce strict XXE refusal on LSW XML responses",
        ),
    )

    val BY_ID: Map<PublicFeedSourceId, PublicFeedDescriptor> = ALL_13_FEEDS.associateBy { it.sourceId }

    fun <T> wrapAsStagedPublicFeed(
        sourceId: PublicFeedSourceId,
        payload: T,
        canonicalMaterial: Any,
    ): TaintedPayload<T> {
        val canonicalJson = CanonicalJson.serialize(canonicalMaterial)
        return TaintedPayload(
            value = payload,
            lifecycleState = TaintedPayload.LIFECYCLE_STAGED_UNVERIFIED,
            originTaint = OriginTaint.EXTERNAL_UNTRUSTED,
            sourceChannel = SourceChannel.PUBLIC_WEB_CRAWL_FEED,
            taintEnvelope = TaintEnvelope(
                origin = OriginTaint.EXTERNAL_UNTRUSTED,
                verified = false,
                fenceTags = listOf("PUBLIC_FEED_${sourceId.code}", TaintedPayload.LIFECYCLE_STAGED_UNVERIFIED),
            ),
            contentSha256 = CanonicalJson.sha256Tagged(canonicalJson),
            quarantineReason = "Public web corpus feed ${sourceId.code} enters strictly as EXTERNAL_UNTRUSTED / STAGED_UNVERIFIED",
        )
    }
}
