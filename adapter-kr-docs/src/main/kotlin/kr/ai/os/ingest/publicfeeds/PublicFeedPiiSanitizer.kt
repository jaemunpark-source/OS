package kr.ai.os.ingest.publicfeeds

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import kr.ai.os.ingest.CsvSecuritySanitizer

data class SanitizedExpenseRow(
    val sourceId: PublicFeedSourceId,
    val datasetId: String,
    val agencyName: String,
    val departmentName: String,
    val executedOn: String,
    val sanitizedTitle: String,
    val sanitizedExecPurpose: String,
    val amountKrw: Long,
    val attendeeCount: Int?,
    val droppedFieldKeys: Set<String>,
    val redactedPatternCount: Int,
)

/**
 * Mandatory pre-commit / pre-ingestion PII sanitizer for Korean public expense feeds
 * (`C1-01` Seoul `OA-22156`/`odExpense`, `C1-02` `data.go.kr` institutional, `S2-08` provincial):
 * 1. Drops `WRITER`, `TARGET_NM`, `TELNO` (and Korean/institutional column aliases) completely.
 * 2. Extracts any explicit name values from dropped `WRITER`/`TARGET_NM` columns first and scrubs
 *    every repeated occurrence inside `TITLE` / `EXEC_PURPOSE` / free-text fields.
 * 3. Regex-strips Korean officials' names (title-anchored, post-title, attendee-list, and
 *    `"홍길동 외 N명"` patterns), phone numbers, RRNs/FRNs, and emails.
 * 4. Neutralizes CSV formula-injection triggers on all surviving text fields.
 */
object PublicFeedPiiSanitizer {
    val MANDATORY_DROPPED_KEYS: Set<String> = setOf(
        "WRITER",
        "TARGET_NM",
        "TELNO",
        "EXEC_LOC_TELNO",
        "DEPT_TELNO",
        "CHARGER_NM",
        "STAFF_NM",
        "MANAGER_NM",
        "REG_USER_NM",
        "작성자",
        "작성자명",
        "대상자",
        "대상자명",
        "대상인원성명",
        "담당자",
        "담당자명",
        "연락처",
        "전화번호",
        "담당자연락처",
        "휴대폰",
        "이메일",
        "EMAIL",
    )

    private val OFFICIAL_TITLES =
        "부시장|시장|부구청장|구청장|부지사|도지사|부군수|군수|부교육감|교육감|차관|장관|" +
            "기획조정실장|실장|본부장|국장|처장|원장|단장|과장|팀장|계장|소장|센터장|위원장|위원|" +
            "이사관|부이사관|서기관|사무관|주무관|주사보|주사|실무관|비서관|보좌관|시의원|도의원|구의원|의원|" +
            "대표이사|대표|이사|부장|차장|대리|담당관|담당자|직원|청장|동장|읍장|면장"

    private val TITLE_BEFORE_NAME_RX = Regex("""($OFFICIAL_TITLES)\s+([가-힣]{2,4})(?=$|[\s,.)/·(외등및])""")
    private val NAME_BEFORE_TITLE_RX = Regex("""(?<=^|[\s,(/·:])([가-힣]{2,4})\s*($OFFICIAL_TITLES)(?=$|[\s,.)/·(외등및])""")
    private val NAME_WITH_GROUP_SUFFIX_RX = Regex("""(?<=^|[\s,(/·:])([가-힣]{2,4})\s*(?:씨|님|외\s*\d+\s*[명인]|등\s*\d+\s*[명인])""")
    private val LABELED_PERSON_RX = Regex("""(참석자|대상자|작성자|담당자|담당|주재|주관|배석)\s*[:：]\s*([가-힣]{2,4}(?:\s*[,·/]\s*[가-힣]{2,4})*)""")
    private val PHONE_RX = Regex("""(?:\b0\d{1,2}[-.\s)]?\d{3,4}[-.\s]?\d{4}\b|\b01[016789]\d{7,8}\b|0\d{1,2}-\*{3,4}-\d{4}|내선\s*\d{3,4})""")
    private val RRN_OR_FRN_RX = Regex("""\b\d{6}-[1-8](?:\d{6}|\*{6})\b""")
    private val EMAIL_RX = Regex("""[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""")
    private val KOREAN_NAME_TOKEN_RX = Regex("""[가-힣]{2,4}""")

    private val NON_NAME_STOPWORDS = setOf(
        "서울", "시청", "구청", "도청", "간담", "회의", "추진", "협의", "격려", "지원",
        "예산", "회계", "세무", "재무", "정책", "행정", "기관", "유관", "부서", "직원",
        "관계", "업무", "식사", "다과", "오찬", "만찬", "현장", "방문", "점검", "홍보",
    )

    fun extractDroppedKeysAndNameTokens(rawRow: Map<String, String>): Pair<Set<String>, Set<String>> {
        val droppedKeys = linkedSetOf<String>()
        val extractedNames = linkedSetOf<String>()
        for ((k, v) in rawRow) {
            val normKey = CanonicalJson.normalizeNfc(k).trim()
            val upperKey = normKey.uppercase()
            if (upperKey in MANDATORY_DROPPED_KEYS || normKey in MANDATORY_DROPPED_KEYS) {
                droppedKeys.add(normKey)
                val isNameField = upperKey.contains("WRITER") || upperKey.contains("TARGET") ||
                    upperKey.contains("_NM") || normKey.contains("작성자") ||
                    normKey.contains("대상자") || normKey.contains("담당자")
                if (isNameField && v.isNotBlank()) {
                    for (m in KOREAN_NAME_TOKEN_RX.findAll(CanonicalJson.normalizeNfc(v))) {
                        val tok = m.value
                        if (tok !in NON_NAME_STOPWORDS && !Regex("^($OFFICIAL_TITLES)$").matches(tok)) {
                            extractedNames.add(tok)
                        }
                    }
                }
            }
        }
        return droppedKeys to extractedNames
    }

    /**
     * Strips phone numbers, RRNs, emails, explicit dropped-column names, and Korean officials' names
     * from free-text fields (`TITLE`, `EXEC_PURPOSE`, `USE_PURPOSE`, etc.), and neutralizes CSV
     * formula injection triggers.
     */
    fun sanitizeFreeText(rawText: String, explicitNamesToScrub: Set<String> = emptySet()): Pair<String, Int> {
        var text = CanonicalJson.normalizeNfc(rawText).trim()
        var redactions = 0

        text = RRN_OR_FRN_RX.replace(text) {
            redactions++
            "[REDACTED_ID]"
        }
        text = EMAIL_RX.replace(text) {
            redactions++
            "[REDACTED_CONTACT]"
        }
        text = PHONE_RX.replace(text) {
            redactions++
            "[REDACTED_TEL]"
        }
        text = LABELED_PERSON_RX.replace(text) { m ->
            redactions++
            "${m.groupValues[1]}: [REDACTED_OFFICIAL]"
        }
        text = TITLE_BEFORE_NAME_RX.replace(text) { m ->
            val candidate = m.groupValues[2]
            if (candidate in NON_NAME_STOPWORDS) {
                m.value
            } else {
                redactions++
                "${m.groupValues[1]} [REDACTED_OFFICIAL]"
            }
        }
        text = NAME_BEFORE_TITLE_RX.replace(text) { m ->
            val candidate = m.groupValues[1]
            if (candidate in NON_NAME_STOPWORDS) {
                m.value
            } else {
                redactions++
                "[REDACTED_OFFICIAL] ${m.groupValues[2]}"
            }
        }
        text = NAME_WITH_GROUP_SUFFIX_RX.replace(text) { m ->
            val candidate = m.groupValues[1]
            if (candidate in NON_NAME_STOPWORDS) {
                m.value
            } else {
                redactions++
                m.value.replaceFirst(candidate, "[REDACTED_OFFICIAL]")
            }
        }
        for (name in explicitNamesToScrub.sortedByDescending { it.length }) {
            if (name.length >= 2 && text.contains(name)) {
                redactions++
                text = text.replace(name, "[REDACTED_OFFICIAL]")
            }
        }
        val safeCell = CsvSecuritySanitizer.neutralizeCell(text)
        return safeCell.sanitized to redactions
    }

    /**
     * Drops all mandatory PII columns (`WRITER`, `TARGET_NM`, `TELNO`, aliases) from a raw map
     * and scrubs all remaining string values.
     */
    fun sanitizeRecordMap(rawRow: Map<String, String>): Pair<Map<String, String>, Set<String>> {
        val (droppedKeys, explicitNames) = extractDroppedKeysAndNameTokens(rawRow)
        val out = linkedMapOf<String, String>()
        for ((k, v) in rawRow) {
            val normKey = CanonicalJson.normalizeNfc(k).trim()
            if (normKey in droppedKeys || normKey.uppercase() in MANDATORY_DROPPED_KEYS) continue
            val (cleanVal, _) = sanitizeFreeText(v, explicitNames)
            out[normKey] = cleanVal
        }
        return out to droppedKeys
    }

    /**
     * Fail-closed post-sanitization verification asserting zero dropped PII columns, zero phone/RRN/email
     * patterns, and zero surviving explicit official names from `WRITER`/`TARGET_NM` remain.
     */
    fun assertZeroPiiLeak(
        sanitizedFields: Map<String, String>,
        forbiddenExplicitNames: Set<String> = emptySet(),
    ) {
        for ((k, v) in sanitizedFields) {
            val normKey = CanonicalJson.normalizeNfc(k).trim()
            if (normKey.uppercase() in MANDATORY_DROPPED_KEYS || normKey in MANDATORY_DROPPED_KEYS) {
                throw Layer0Error("ERR_PII_COLUMN_NOT_DROPPED", "Mandatory PII column '$normKey' leaked past sanitizer")
            }
            if (PHONE_RX.containsMatchIn(v)) {
                throw Layer0Error("ERR_PII_PHONE_LEAK", "Phone number survived sanitization in field '$normKey'")
            }
            if (RRN_OR_FRN_RX.containsMatchIn(v)) {
                throw Layer0Error("ERR_PII_ID_LEAK", "RRN/FRN survived sanitization in field '$normKey'")
            }
            if (EMAIL_RX.containsMatchIn(v)) {
                throw Layer0Error("ERR_PII_EMAIL_LEAK", "Email survived sanitization in field '$normKey'")
            }
            for (name in forbiddenExplicitNames) {
                if (name.length >= 2 && v.contains(name)) {
                    throw Layer0Error("ERR_PII_NAME_LEAK", "Dropped official name leaked in field '$normKey'")
                }
            }
        }
    }
}
