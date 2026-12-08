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
 * 2. Strips titles/suffixes from dropped name columns first so glued forms (`김가온주무관`,
 *    `김가온외 5명`, `대상인원성명`) yield exact Korean names to scrub from all free-text fields.
 * 3. Regex-strips Korean officials' names (compound/dept-prefixed titles, no-space titles, spaced
 *    Hangul names, comma/dot multi-name lists, Korean particles `의/과/와/은/는/이/가/을/를/께/님/씨`,
 *    bracketed & labeled attendee lists), all Korean phone variants, RRNs/FRNs (raw & masked), and emails.
 * 4. Neutralizes CSV formula-injection triggers on all surviving text fields.
 */
object PublicFeedPiiSanitizer {
    val MANDATORY_DROPPED_KEYS: Set<String> = setOf(
        "WRITER",
        "WRITER_NM",
        "TARGET_NM",
        "TELNO",
        "EXEC_TELNO",
        "EXEC_LOC_TELNO",
        "DEPT_TELNO",
        "PHONE",
        "MOBILE",
        "CHARGER_NM",
        "STAFF_NM",
        "MANAGER_NM",
        "REG_USER_NM",
        "작성자",
        "작성자명",
        "대상자",
        "대상자명",
        "대상인원성명",
        "참석자",
        "참석자명",
        "성명",
        "담당자",
        "담당자명",
        "연락처",
        "전화번호",
        "담당자연락처",
        "휴대폰",
        "이메일",
        "EMAIL",
    )

    private val CORE_TITLES =
        "부시장|시장|부구청장|구청장|부지사|도지사|부군수|군수|부교육감|교육감|차관|장관|" +
            "기획조정실장|행정국장|재무국장|세무과장|예산과장|총무과장|실장|본부장|국장|처장|원장|단장|" +
            "과장|팀장|계장|소장|센터장|위원장|위원|이사관|부이사관|서기관|사무관|주무관|주사보|주사|" +
            "실무관|비서관|보좌관|시의원|도의원|구의원|의원|대표이사|대표|이사|부장|차장|대리|" +
            "담당관|담당자|직원|청장|동장|읍장|면장"

    private val PARTICLE_OR_END = """(?=$|[\s,.)\]/·(외등및]|(?:의|과|와|은|는|이|가|을|를|께|에게|님|씨)(?=$|[\s,.)\]/·(]))"""

    // Matches spaced Hangul name (`김 가 온`) or compact 2-4 char name (`김가온`)
    private val NAME_ATOM = """(?:[가-힣]\s+[가-힣]\s+[가-힣]|[가-힣]{2,4})"""
    private val NON_TITLE_CONTINUATION_ATOM = """(?!(?:[가-힣]{0,4})?(?:$CORE_TITLES)(?:$|[가-힣\s,.)\]/·]))$NAME_ATOM"""

    // 1. Labeled lists: `참석자: 김가온, 박서준`, `참석자(김가온, 박서준)`, `참석: 김가온`, `대상: 김가온`, `담당: 이도현`
    private val LABELED_PERSON_COLON_RX = Regex(
        """(참석자|참석|대상자|대상|작성자|담당자|담당|주재|주관|배석)\s*[:：]\s*($NAME_ATOM(?:\s*[,·/]\s*$NON_TITLE_CONTINUATION_ATOM)*)""",
    )
    private val LABELED_PERSON_PAREN_RX = Regex(
        """(참석자|참석|대상자|대상|작성자|담당자|담당)\s*\(\s*($NAME_ATOM(?:\s*[,·/]\s*$NON_TITLE_CONTINUATION_ATOM)*)\s*\)""",
    )

    // 2. Title before single or comma/dot-separated multiple names (optional space: `과장 김가온, 박서준`, `과장김가온`, `세무과장 김가온의`)
    private val TITLE_BEFORE_NAMES_RX = Regex(
        """((?:[가-힣]{1,4})?(?:$CORE_TITLES))(\s*)($NON_TITLE_CONTINUATION_ATOM(?:\s*[,·/]\s*$NON_TITLE_CONTINUATION_ATOM)*)$PARTICLE_OR_END""",
    )

    // 3. Name before (optional dept prefix +) title + optional honorific `님`/`씨` (`홍길동 팀장님`, `김가온 세무과장`, `[홍길동 과장]`, `홍길동 과장의`)
    private val NAME_BEFORE_TITLE_RX = Regex(
        """(?<=^|[\s,(\[/·:])($NAME_ATOM)\s+((?:[가-힣]{1,4})?(?:$CORE_TITLES)(?:님|씨)?)$PARTICLE_OR_END""",
    )
    private val NAME_GLUED_BEFORE_TITLE_RX = Regex(
        """(?<=^|[\s,(\[/·:])([가-힣]{2,4})($CORE_TITLES)(?:님|씨)?$PARTICLE_OR_END""",
    )

    // 4. Name with group/honorific suffix (`김가온 외 5명`, `박서준 등 3인`, `이도현 씨`, `정수진 님`)
    private val NAME_WITH_GROUP_SUFFIX_RX = Regex(
        """(?<=^|[\s,(\[/·:])([가-힣]{2,4})\s*(?:씨|님|외\s*\d+\s*[명인]|등\s*\d+\s*[명인])""",
    )

    // Comprehensive Korean phone regex with bounded [ \t]{0,4} separators (strictly O(N), zero ReDoS):
    // +82, (02) 2133-0101, TEL02-..., HP010-..., spaced dashes, masked ****/XXXX, compact 010xxxxxxxx, 내선
    private val PHONE_RX = Regex(
        """(?:\+82[ \t]{0,4}(?:[-.][ \t]{0,4})?(?:0)?\d{1,2}[ \t]{0,4}(?:[-.][ \t]{0,4})?(?:\d{3,4}|\*{3,4}|[Xx]{3,4})[ \t]{0,4}(?:[-.][ \t]{0,4})?(?:\d{4}|\*{4}|[Xx]{4})|""" +
            """\(0\d{1,2}\)[ \t]{0,4}(?:\d{3,4}|\*{3,4}|[Xx]{3,4})[ \t]{0,4}(?:[-.][ \t]{0,4})?(?:\d{4}|\*{4}|[Xx]{4})|""" +
            """(?:(?<![0-9])0\d{1,2}[ \t]{0,4}[-.][ \t]{0,4}(?:\d{3,4}|\*{3,4}|[Xx]{3,4})[ \t]{0,4}[-.][ \t]{0,4}(?:\d{4}|\*{4}|[Xx]{4}))|""" +
            """(?<![0-9])01[016789]\d{7,8}(?![0-9])|""" +
            """내선[ \t]{0,4}(?:[:：][ \t]{0,4})?\d{3,4})""",
    )

    // Raw or masked Korean RRN/FRN (`880101-1234567`, `880101-1******`) without broken trailing `\b` after `*`
    private val RRN_OR_FRN_RX = Regex("""(?<!\d)\d{6}-[1-8](?:\d{6}|\*{6})(?![\d*])""")
    // Bounded-label RFC 5321 email pattern (strictly O(N), zero quadratic backtracking on long runs without '@')
    private val EMAIL_RX = Regex("""(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,16}[A-Za-z]{2,24}(?![A-Za-z0-9-])""")
    private val TITLE_STRIP_RX = Regex("""(?:$CORE_TITLES)""")
    private val GROUP_SUFFIX_STRIP_RX = Regex("""(?:외\s*\d+\s*[명인]|등\s*\d+\s*[명인]|님|씨)""")
    private val SPACED_KOREAN_NAME_RX = Regex("""[가-힣][ \t]+[가-힣][ \t]+[가-힣]""")
    private val KOREAN_NAME_TOKEN_RX = Regex("""[가-힣]{2,4}""")

    private val NON_NAME_STOPWORDS = setOf(
        "서울", "시청", "구청", "도청", "간담", "간담회", "회의", "추진", "협의", "격려", "지원",
        "예산", "회계", "세무", "재무", "정책", "행정", "기관", "유관", "부서", "직원", "기획",
        "관계", "업무", "식사", "다과", "오찬", "만찬", "현장", "방문", "점검", "홍보", "총무",
        "경제", "복지", "안전", "교통", "환경", "문화", "체육", "교육", "법무", "감사", "민원",
        "취소", "환입", "정산", "지급", "집행", "시책", "유관기관", "지방세", "중소기업", "공공기관",
        "경영", "경영지원", "재무회계", "세정", "경제정책", "기획조정",
    )

    private fun isDroppedKey(normKey: String): Boolean {
        val upper = normKey.uppercase()
        return upper in MANDATORY_DROPPED_KEYS || normKey in MANDATORY_DROPPED_KEYS
    }

    private fun isNameBearingKey(normKey: String): Boolean {
        val upper = normKey.uppercase()
        return upper.contains("WRITER") ||
            upper.contains("TARGET") ||
            upper.contains("_NM") ||
            normKey.contains("작성자") ||
            normKey.contains("대상자") ||
            normKey.contains("담당자") ||
            normKey.contains("참석자") ||
            normKey.contains("성명")
    }

    private fun extractCandidateKoreanNamesFromField(rawValue: String): Set<String> {
        val cleaned = GROUP_SUFFIX_STRIP_RX.replace(
            TITLE_STRIP_RX.replace(CanonicalJson.normalizeNfc(rawValue), " "),
            " ",
        )
        val out = linkedSetOf<String>()
        for (m in SPACED_KOREAN_NAME_RX.findAll(cleaned)) {
            val spaced = m.value
            val compact = spaced.replace(Regex("[ \t]+"), "")
            if (compact !in NON_NAME_STOPWORDS && !Regex("^($CORE_TITLES)$").matches(compact)) {
                out.add(spaced)
                out.add(compact)
            }
        }
        for (m in KOREAN_NAME_TOKEN_RX.findAll(cleaned)) {
            val tok = m.value
            if (tok !in NON_NAME_STOPWORDS && !Regex("^($CORE_TITLES)$").matches(tok)) {
                out.add(tok)
            }
        }
        return out
    }

    fun extractDroppedKeysAndNameTokens(rawRow: Map<String, String>): Pair<Set<String>, Set<String>> {
        val droppedKeys = linkedSetOf<String>()
        val extractedNames = linkedSetOf<String>()
        for ((k, v) in rawRow) {
            val normKey = CanonicalJson.normalizeNfc(k).trim()
            if (isDroppedKey(normKey)) {
                droppedKeys.add(normKey)
                if (isNameBearingKey(normKey) && v.isNotBlank()) {
                    extractedNames.addAll(extractCandidateKoreanNamesFromField(v))
                }
            }
        }
        return droppedKeys to extractedNames
    }

    private fun isPlausibleNameList(segment: String): Boolean {
        val atoms = segment.split(Regex("""\s*[,·/]\s*""")).map { it.replace(" ", "") }.filter { it.isNotEmpty() }
        if (atoms.isEmpty()) return false
        return atoms.any { atom -> atom.length in 2..4 && atom !in NON_NAME_STOPWORDS && !Regex("^($CORE_TITLES)$").matches(atom) }
    }

    /**
     * Strips phone numbers, RRNs/FRNs (raw & masked), emails, explicit dropped-column names,
     * and Korean officials' names from free-text fields (`TITLE`, `EXEC_PURPOSE`, `DEPT_NM`, etc.),
     * and neutralizes CSV formula injection triggers.
     */
    fun sanitizeFreeText(
        rawText: String,
        explicitNamesToScrub: Set<String> = emptySet(),
        maxCellChars: Int = kr.ai.os.ingest.ArchiveSecurityLimits.DEFAULT.maxCellChars,
    ): Pair<String, Int> {
        if (rawText.length > maxCellChars) {
            throw Layer0Error("ERR_CSV_CELL_TOO_LARGE", "Public feed text cell length=${rawText.length} exceeds maxCellChars=$maxCellChars")
        }
        var text = CanonicalJson.normalizeNfc(rawText).trim()
        var redactions = 0

        // Bounded fixed-point loop prevents single-pass sanitizer splices (e.g., "내선 123402-2133-0101")
        // from uncovering a second phone/RRN/name token after an adjacent match is redacted.
        for (pass in 0 until 4) {
            val beforePass = text
            text = RRN_OR_FRN_RX.replace(text) {
                redactions++
                "[REDACTED_ID]"
            }
            if (text.contains('@')) {
                text = EMAIL_RX.replace(text) {
                    redactions++
                    "[REDACTED_CONTACT]"
                }
            }
            text = PHONE_RX.replace(text) {
                redactions++
                "[REDACTED_TEL]"
            }
            text = LABELED_PERSON_COLON_RX.replace(text) { m ->
                if (!isPlausibleNameList(m.groupValues[2])) {
                    m.value
                } else {
                    redactions++
                    "${m.groupValues[1]}: [REDACTED_OFFICIAL]"
                }
            }
            text = LABELED_PERSON_PAREN_RX.replace(text) { m ->
                if (!isPlausibleNameList(m.groupValues[2])) {
                    m.value
                } else {
                    redactions++
                    "${m.groupValues[1]}([REDACTED_OFFICIAL])"
                }
            }
            // Apply name-before-title BEFORE title-before-names so "김가온 세무과장" redacts 김가온, not 세무.
            text = NAME_BEFORE_TITLE_RX.replace(text) { m ->
                val candidateCompact = m.groupValues[1].replace(" ", "")
                if (candidateCompact in NON_NAME_STOPWORDS || Regex("^($CORE_TITLES)$").matches(candidateCompact)) {
                    m.value
                } else {
                    redactions++
                    "[REDACTED_OFFICIAL] ${m.groupValues[2]}"
                }
            }
            text = NAME_GLUED_BEFORE_TITLE_RX.replace(text) { m ->
                val candidate = m.groupValues[1]
                if (candidate in NON_NAME_STOPWORDS || Regex("^($CORE_TITLES)$").matches(candidate)) {
                    m.value
                } else {
                    redactions++
                    "[REDACTED_OFFICIAL] ${m.groupValues[2]}"
                }
            }
            text = TITLE_BEFORE_NAMES_RX.replace(text) { m ->
                val titlePart = m.groupValues[1]
                val namesPart = m.groupValues[3]
                if (!isPlausibleNameList(namesPart)) {
                    m.value
                } else {
                    val atoms = namesPart.split(Regex("""\s*[,·/]\s*"""))
                    val redactedAtoms = atoms.map { atom ->
                        val compact = atom.replace(" ", "")
                        if (compact in NON_NAME_STOPWORDS || Regex("^($CORE_TITLES)$").matches(compact)) {
                            atom
                        } else {
                            redactions++
                            "[REDACTED_OFFICIAL]"
                        }
                    }
                    "$titlePart ${redactedAtoms.joinToString(", ")}"
                }
            }
            text = NAME_WITH_GROUP_SUFFIX_RX.replace(text) { m ->
                val candidate = m.groupValues[1]
                if (candidate in NON_NAME_STOPWORDS || Regex("^($CORE_TITLES)$").matches(candidate)) {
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
            if (text == beforePass) break
        }
        // Neutralize CSV formula injection ONCE after PII placeholder expansion so cells at maxCellChars
        // never fail on synthetic placeholder/apostrophe length expansion.
        val safeCell = CsvSecuritySanitizer.neutralizeCell(text, maxOf(maxCellChars, text.length))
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
            if (normKey in droppedKeys || isDroppedKey(normKey)) continue
            val (cleanVal, _) = sanitizeFreeText(v, explicitNames)
            out[normKey] = cleanVal
        }
        return out to droppedKeys
    }

    /**
     * Fail-closed post-sanitization verification asserting zero dropped PII columns, zero phone/RRN/email
     * patterns, zero residual labeled attendee/official name lists, and zero surviving explicit names.
     */
    fun assertZeroPiiLeak(
        sanitizedFields: Map<String, String>,
        forbiddenExplicitNames: Set<String> = emptySet(),
    ) {
        for ((k, v) in sanitizedFields) {
            val normKey = CanonicalJson.normalizeNfc(k).trim()
            if (isDroppedKey(normKey)) {
                throw Layer0Error("ERR_PII_COLUMN_NOT_DROPPED", "Mandatory PII column '$normKey' leaked past sanitizer")
            }
            if (PHONE_RX.containsMatchIn(v)) {
                throw Layer0Error("ERR_PII_PHONE_LEAK", "Phone number survived sanitization in field '$normKey'")
            }
            if (RRN_OR_FRN_RX.containsMatchIn(v)) {
                throw Layer0Error("ERR_PII_ID_LEAK", "RRN/FRN survived sanitization in field '$normKey'")
            }
            if (v.contains('@') && EMAIL_RX.containsMatchIn(v)) {
                throw Layer0Error("ERR_PII_EMAIL_LEAK", "Email survived sanitization in field '$normKey'")
            }
            for (m in LABELED_PERSON_COLON_RX.findAll(v)) {
                if (isPlausibleNameList(m.groupValues[2])) {
                    throw Layer0Error("ERR_PII_NAME_LEAK", "Labeled official name survived sanitization in field '$normKey'")
                }
            }
            for (m in LABELED_PERSON_PAREN_RX.findAll(v)) {
                if (isPlausibleNameList(m.groupValues[2])) {
                    throw Layer0Error("ERR_PII_NAME_LEAK", "Parenthesized official name survived sanitization in field '$normKey'")
                }
            }
            for (name in forbiddenExplicitNames) {
                if (name.length >= 2 && v.contains(name)) {
                    throw Layer0Error("ERR_PII_NAME_LEAK", "Dropped official name leaked in field '$normKey'")
                }
            }
        }
    }
}
