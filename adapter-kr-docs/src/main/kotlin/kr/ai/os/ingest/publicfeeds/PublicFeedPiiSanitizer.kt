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

    private val CORE_TITLE_EXACT_RX = Regex("""^(?:$CORE_TITLES)$""")

    private val COMPOUND_SURNAME_SET = setOf(
        "남궁", "황보", "제갈", "사공", "선우", "서문", "독고", "동방",
        "어금", "망절", "강전", "장곡", "소봉", "황목", "등정", "무본", "남택",
    )
    private val COMPOUND_SURNAMES = COMPOUND_SURNAME_SET.joinToString("|")
    private val SPACED_COMPOUND_SURNAMES =
        "남[ \\t]{1,2}궁|황[ \\t]{1,2}보|제[ \\t]{1,2}갈|사[ \\t]{1,2}공|선[ \\t]{1,2}우|서[ \\t]{1,2}문|독[ \\t]{1,2}고|동[ \\t]{1,2}방"

    // Excludes single-char conjunctions/group markers so spaced names never consume trailing `및`/`등`/`외`/`씨`/`님`.
    private val SPACED_SYL = "[가-힣&&[^및등외씨님]]"
    private val PARTICLE_OR_END = """(?=$|[\s,.)\]/·(외등및]|(?:의|과|와|은|는|이|가|을|를|께|에게|님|씨)(?=$|[\s,.)\]/·(]))"""

    // Strictly bounded O(N) spaced Hangul names covering 2-, 3-, and 4-char names (incl. 2-char surnames).
    private val SPACED_NAME_ATOM =
        """(?:""" +
            """$SPACED_SYL[ \t]{1,2}$SPACED_SYL[ \t]{1,2}$SPACED_SYL[ \t]{1,2}$SPACED_SYL(?![가-힣])|""" +
            """(?:$COMPOUND_SURNAMES)[ \t]{1,2}$SPACED_SYL[ \t]{1,2}$SPACED_SYL(?![가-힣])|""" +
            """(?:$SPACED_COMPOUND_SURNAMES)[ \t]{1,2}[가-힣]{2}|""" +
            """(?:$COMPOUND_SURNAMES)[ \t]{1,2}[가-힣]{2}|""" +
            """$SPACED_SYL[ \t]{1,2}$SPACED_SYL[ \t]{1,2}$SPACED_SYL(?![가-힣])|""" +
            """(?:$COMPOUND_SURNAMES)[ \t]{1,2}$SPACED_SYL(?![가-힣])|""" +
            """$SPACED_SYL[ \t]{1,2}[가-힣]{2}|""" +
            """$SPACED_SYL[ \t]{1,2}$SPACED_SYL(?![가-힣])""" +
            """)"""

    private val NAME_ATOM = """(?:$SPACED_NAME_ATOM|[가-힣]{2,4})"""
    private val NON_TITLE_CONTINUATION_ATOM = """(?!(?:[가-힣]{0,4})?(?:$CORE_TITLES)(?:$|[가-힣\s,.)\]/·(]))$NAME_ATOM"""
    private val NAME_LIST_EXPR = """$NON_TITLE_CONTINUATION_ATOM(?:[ \t]{0,2}[,·/][ \t]{0,2}$NON_TITLE_CONTINUATION_ATOM)*"""
    private val OPTIONAL_PAREN_GROUP_SUFFIX = """(?:[ \t]{0,2}(?:외[ \t]{0,2}(?:\d+[ \t]{0,2}[명인]|다수)|등(?:[ \t]{0,2}\d+[ \t]{0,2}[명인])?))?"""

    // Labeled attendee/contact lists: `참석자: 김가온, 박서준`, `참석자(김가온, 박서준)`
    private val LABELED_PERSON_COLON_RX = Regex(
        """(참석자|참석|대상자|대상|작성자|담당자|담당|주재|주관|배석)[ \t]{0,2}[:：][ \t]{0,2}($NAME_LIST_EXPR)""",
    )
    private val LABELED_PERSON_PAREN_RX = Regex(
        """(참석자|참석|대상자|대상|작성자|담당자|담당)[ \t]{0,2}\([ \t]{0,2}($NAME_LIST_EXPR)($OPTIONAL_PAREN_GROUP_SUFFIX)[ \t]{0,2}\)""",
    )

    // Parenthesized title/name forms: `홍길동(팀장)`, `김철수(재무과장)`, `과장(김철수)`, `팀장(홍길동, 박영희)`
    private val NAMES_PAREN_TITLE_RX = Regex(
        """(?<![가-힣])($NAME_LIST_EXPR)[ \t]{0,2}\([ \t]{0,2}((?:[가-힣]{1,4})?(?:$CORE_TITLES)(?:님|씨)?)[ \t]{0,2}\)""",
    )
    private val TITLE_PAREN_NAMES_RX = Regex(
        """((?:[가-힣]{1,4})?(?:$CORE_TITLES))[ \t]{0,2}\([ \t]{0,2}($NAME_LIST_EXPR)($OPTIONAL_PAREN_GROUP_SUFFIX)[ \t]{0,2}\)""",
    )

    // Title before single or comma/dot/slash multiple names (`과장 김가온, 박서준`, `과장김가온`, `세무과장 김가온의`)
    private val TITLE_BEFORE_NAMES_RX = Regex(
        """((?:[가-힣]{1,4})?(?:$CORE_TITLES))([ \t]{0,2})($NAME_LIST_EXPR)$PARTICLE_OR_END""",
    )

    // Single or comma/dot/slash multi-name list before (optional dept prefix +) title (`김철수, 박영희 과장`, `홍길동 팀장님`)
    private val NAME_BEFORE_TITLE_RX = Regex(
        """(?<![가-힣])($NAME_LIST_EXPR)[ \t]{1,2}((?:[가-힣]{1,4})?(?:$CORE_TITLES)(?:님|씨)?)$PARTICLE_OR_END""",
    )
    private val NAME_GLUED_BEFORE_TITLE_RX = Regex(
        """(?<![가-힣])([가-힣]{2,4})($CORE_TITLES)(?:님|씨)?$PARTICLE_OR_END""",
    )

    // Name (compact or spaced 2..4 chars) with group/honorific suffix (`이 산 외 3명`, `남 궁 민 수 외 다수`, `윤재호 등`)
    private val NAME_WITH_GROUP_SUFFIX_RX = Regex(
        """(?<![가-힣])($NAME_ATOM)(?:[ \t]{0,2}(?:씨(?=$|[\s,.)\]/·(])|님(?=$|[\s,.)\]/·(])|외[ \t]{0,2}(?:\d+[ \t]{0,2}[명인]|다수)|등[ \t]{0,2}\d+[ \t]{0,2}[명인])|[ \t]{1,2}등(?=$|[\s,.)\]/·(]))""",
    )

    private val PHONE_MID = """(?:\d{3,4}|\*{3,4}|[Xx]{3,4}|●{3,4})"""
    private val PHONE_LAST = """(?:\d{4}|\*{4}|[Xx]{4}|●{4})"""
    private val KR_AREA_OR_CARRIER = """0(?:2|1[016789]|70|80|50\d?|[3-6][1-5])"""

    // Comprehensive Korean phone regex with strictly bounded separators (O(N), zero ReDoS):
    // +82, (02) 2133-0101, 02)2133-0101, 02) 2133-0101, 010 1234 5678, 02 2133 0101, dash/dot, compact 01x/070, 내선
    private val PHONE_RX = Regex(
        """(?:\+82[ \t]{0,4}(?:[-.][ \t]{0,4})?(?:0)?\d{1,2}[ \t]{0,4}(?:[-.][ \t]{0,4})?$PHONE_MID[ \t]{0,4}(?:[-.][ \t]{0,4})?$PHONE_LAST|""" +
            """(?:\(0\d{1,2}\)|(?<![0-9])0\d{1,2}\))[ \t]{0,4}$PHONE_MID[ \t]{0,4}(?:[-.][ \t]{0,4})?$PHONE_LAST|""" +
            """(?<![0-9])0\d{1,2}[ \t]{0,4}[-.][ \t]{0,4}$PHONE_MID[ \t]{0,4}(?:[-.][ \t]{0,4}|[ \t]{1,2})$PHONE_LAST(?![0-9])|""" +
            """(?<![0-9])$KR_AREA_OR_CARRIER[ \t]{1,2}$PHONE_MID[ \t]{1,2}$PHONE_LAST(?![0-9])|""" +
            """(?<![0-9])(?:01[016789]|070)\d{7,8}(?![0-9])|""" +
            """내선[ \t]{0,4}(?:[:：][ \t]{0,4})?\d{3,4})""",
    )

    // Raw or masked Korean RRN/FRN (`880101-1234567`, `880101 - 1234567`, `880101-1******`, `880101-1●●●●●●`, `880101-1xxxxxx`)
    private val RRN_OR_FRN_RX = Regex(
        """(?<!\d)\d{6}[ \t]{0,2}-[ \t]{0,2}(?:[1-8](?:\d{6}|[\*●Xx]{6}|\d[\*●Xx]{5}|\d{2}[\*●Xx]{4}|\d{3}[\*●Xx]{3})|[\*●Xx]{7})(?![\d\*●Xx])""",
    )
    // Bounded-label RFC 5321 email pattern (strictly O(N), zero quadratic backtracking on long runs without '@')
    private val EMAIL_RX = Regex("""(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,16}[A-Za-z]{2,24}(?![A-Za-z0-9-])""")
    private val TITLE_STRIP_RX = Regex("""(?:$CORE_TITLES)""")
    private val GROUP_SUFFIX_STRIP_RX = Regex(
        """(?:외[ \t]{0,2}(?:\d+[ \t]{0,2}[명인]|다수)|등[ \t]{0,2}\d+[ \t]{0,2}[명인]|[ \t]{1,2}등(?=$|[\s,.)\]/·(])|님|씨)""",
    )
    private val SPACED_KOREAN_NAME_RX = Regex(SPACED_NAME_ATOM)
    private val KOREAN_NAME_TOKEN_RX = Regex("""[가-힣]{2,4}""")
    private val LIST_SPLIT_RX = Regex("""[ \t]{0,2}[,·/][ \t]{0,2}""")
    private val INLINE_WS_RX = Regex("""[ \t]+""")

    // Non-surname Korean determiners that precede 2-char nouns (`각 부서`, `본 사업`, `총 예산`)
    private val NON_SURNAME_DETERMINERS = setOf("각", "본", "총", "매", "타", "신", "구")

    // Administrative/corporate 2-char roots that never form personal names (excludes valid given names like `지원`)
    private val ADMIN_NOUN_ROOTS = setOf(
        "서울", "시청", "구청", "도청", "군청", "간담", "회의", "추진", "협의", "격려",
        "예산", "회계", "세무", "재무", "정책", "행정", "기관", "유관", "부서", "직원", "기획",
        "관계", "관련", "업무", "식사", "다과", "오찬", "만찬", "조찬", "현장", "방문", "점검",
        "홍보", "총무", "경제", "복지", "안전", "교통", "환경", "문화", "체육", "교육", "법무",
        "감사", "민원", "취소", "환입", "정산", "지급", "집행", "지출", "시책", "경영", "세정",
        "조정", "정정", "운영", "관리", "검토", "보고", "협력", "상담", "출장", "포상", "표창",
        "개최", "참석", "진행", "결제", "구매", "구입", "반납", "회식", "식대", "논의", "토론",
        "면담", "초청", "접대", "의전", "대외", "외부", "내부", "민간", "공공", "행사", "사업",
        "지방", "중소", "기업", "자료", "내역", "품의", "계약", "발주", "입찰", "납품", "검수",
        "심사", "조사", "평가", "승인", "결재", "기안", "안내", "공고", "협조", "요청", "신청",
        "접수", "처리", "조치", "대응", "대책", "계획", "방안", "전략", "과제", "성과", "실적",
        "현황", "통계", "분석", "연구", "용역", "자문", "연수", "훈련", "견학", "시찰", "위문",
        "축하", "조의", "경조", "화환", "청사", "시설", "물품", "자산", "결산", "보안", "전산",
    )

    private val ADMIN_3CHAR_SUFFIXES = setOf(
        '회', '단', '식', '비', '금', '료', '건', '실', '국', '과', '부', '처', '청', '팀', '원', '소', '자', '진',
    )

    private val NON_NAME_STOPWORDS = ADMIN_NOUN_ROOTS + setOf(
        "지원", "간담회", "협의회", "보고회", "설명회", "위원회", "심의회", "자문회", "공청회", "토론회",
        "업무협의", "시책추진", "업무추진", "예산조정", "예산정산", "현장점검", "현장방문", "직원격려",
        "부서운영", "대외협력", "민원상담", "취소환입", "정정환입", "오찬간담", "만찬간담", "식사간담",
        "행사지원", "사업추진", "자료검토", "업무보고", "정책협의", "유관기관", "관계기관", "관련부서",
        "담당부서", "유관부서", "지방세", "중소기업", "공공기관", "경영지원", "재무회계", "경제정책",
        "기획조정", "관계자", "추진단", "실무진", "참석자", "대상자", "작성자", "담당자", "워크숍",
        "세미나", "기념식", "추진비", "지급품의", "집행내역", "사용목적", "부분취소", "오기정정",
    )

    private fun isPlausibleKoreanName(rawAtom: String): Boolean {
        val trimmed = rawAtom.trim()
        if (trimmed.isEmpty()) return false
        val parts = trimmed.split(INLINE_WS_RX).filter { it.isNotEmpty() }
        val compact = parts.joinToString("")
        if (compact.length !in 2..4) return false
        if (!compact.all { it in '가'..'힣' }) return false
        if (compact in NON_NAME_STOPWORDS || CORE_TITLE_EXACT_RX.matches(compact)) return false
        if (parts.size == 2 && parts[0].length == 1 && parts[1].length == 2) {
            if (parts[0] in NON_SURNAME_DETERMINERS ||
                parts[1] in ADMIN_NOUN_ROOTS ||
                CORE_TITLE_EXACT_RX.matches(parts[1])
            ) {
                return false
            }
        }
        if (compact.length == 3 &&
            compact.substring(0, 2) in ADMIN_NOUN_ROOTS &&
            compact[2] in ADMIN_3CHAR_SUFFIXES
        ) {
            return false
        }
        if (compact.length == 4 && compact.substring(0, 2) !in COMPOUND_SURNAME_SET) {
            if (compact.substring(0, 2) in ADMIN_NOUN_ROOTS || compact.substring(2, 4) in ADMIN_NOUN_ROOTS) {
                return false
            }
        }
        return true
    }

    private fun buildFlexibleNameRegex(name: String): Regex? {
        val compact = name.replace(INLINE_WS_RX, "")
        if (compact.length < 2 || !compact.all { it in '가'..'힣' }) return null
        val pattern = compact.map { Regex.escape(it.toString()) }.joinToString("""[ \t]{0,2}""")
        return Regex(pattern)
    }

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
            val compact = spaced.replace(INLINE_WS_RX, "")
            if (isPlausibleKoreanName(spaced)) {
                out.add(spaced)
                out.add(compact)
            }
        }
        for (m in KOREAN_NAME_TOKEN_RX.findAll(cleaned)) {
            val tok = m.value
            if (isPlausibleKoreanName(tok)) {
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
        val atoms = segment.split(LIST_SPLIT_RX).map { it.trim() }.filter { it.isNotEmpty() }
        if (atoms.isEmpty()) return false
        return atoms.any { isPlausibleKoreanName(it) }
    }

    private fun redactNameListSegment(segment: String, onRedacted: () -> Unit): String {
        val atoms = segment.split(LIST_SPLIT_RX)
        val redactedAtoms = atoms.map { atom ->
            if (isPlausibleKoreanName(atom)) {
                onRedacted()
                "[REDACTED_OFFICIAL]"
            } else {
                atom
            }
        }
        return redactedAtoms.joinToString(", ")
    }

    private fun runPiiScrubPasses(
        input: String,
        flexibleExplicitPatterns: List<Pair<String, Regex?>>,
    ): Pair<String, Int> {
        var text = input
        var redactions = 0

        // Bounded fixed-point loop prevents single-pass sanitizer splices (e.g., "내선 123402-2133-0101")
        // from uncovering a second phone/RRN/name token after an adjacent match is redacted.
        for (pass in 0 until 6) {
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
                    val replaced = redactNameListSegment(m.groupValues[2]) { redactions++ }
                    "${m.groupValues[1]}: $replaced"
                }
            }
            text = LABELED_PERSON_PAREN_RX.replace(text) { m ->
                if (!isPlausibleNameList(m.groupValues[2])) {
                    m.value
                } else {
                    val replaced = redactNameListSegment(m.groupValues[2]) { redactions++ }
                    "${m.groupValues[1]}($replaced${m.groupValues[3]})"
                }
            }
            text = NAMES_PAREN_TITLE_RX.replace(text) { m ->
                if (!isPlausibleNameList(m.groupValues[1])) {
                    m.value
                } else {
                    val replaced = redactNameListSegment(m.groupValues[1]) { redactions++ }
                    "$replaced(${m.groupValues[2]})"
                }
            }
            text = TITLE_PAREN_NAMES_RX.replace(text) { m ->
                if (!isPlausibleNameList(m.groupValues[2])) {
                    m.value
                } else {
                    val replaced = redactNameListSegment(m.groupValues[2]) { redactions++ }
                    "${m.groupValues[1]}($replaced${m.groupValues[3]})"
                }
            }
            // Apply name-before-title BEFORE title-before-names so "김가온 세무과장" redacts 김가온, not 세무.
            text = NAME_BEFORE_TITLE_RX.replace(text) { m ->
                if (!isPlausibleNameList(m.groupValues[1])) {
                    m.value
                } else {
                    val replaced = redactNameListSegment(m.groupValues[1]) { redactions++ }
                    "$replaced ${m.groupValues[2]}"
                }
            }
            text = NAME_GLUED_BEFORE_TITLE_RX.replace(text) { m ->
                val candidate = m.groupValues[1]
                if (!isPlausibleKoreanName(candidate)) {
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
                    val replaced = redactNameListSegment(namesPart) { redactions++ }
                    "$titlePart $replaced"
                }
            }
            text = NAME_WITH_GROUP_SUFFIX_RX.replace(text) { m ->
                val candidate = m.groupValues[1]
                if (!isPlausibleKoreanName(candidate)) {
                    m.value
                } else {
                    redactions++
                    m.value.replaceFirst(candidate, "[REDACTED_OFFICIAL]")
                }
            }
            for ((rawName, flexRx) in flexibleExplicitPatterns) {
                if (flexRx != null) {
                    text = flexRx.replace(text) {
                        redactions++
                        "[REDACTED_OFFICIAL]"
                    }
                } else if (rawName.length >= 2 && text.contains(rawName)) {
                    redactions++
                    text = text.replace(rawName, "[REDACTED_OFFICIAL]")
                }
            }
            if (text == beforePass) break
        }
        return text to redactions
    }

    /**
     * Strips phone numbers, RRNs/FRNs (raw & masked), emails, explicit dropped-column names
     * (compact + flexible-space variants), and Korean officials' names from free-text fields
     * (`TITLE`, `EXEC_PURPOSE`, `DEPT_NM`, etc.), and neutralizes CSV formula injection triggers.
     */
    fun sanitizeFreeText(
        rawText: String,
        explicitNamesToScrub: Set<String> = emptySet(),
        maxCellChars: Int = kr.ai.os.ingest.ArchiveSecurityLimits.DEFAULT.maxCellChars,
    ): Pair<String, Int> {
        if (rawText.length > maxCellChars) {
            throw Layer0Error("ERR_CSV_CELL_TOO_LARGE", "Public feed text cell length=${rawText.length} exceeds maxCellChars=$maxCellChars")
        }
        val normalized = CanonicalJson.normalizeNfc(rawText).trim()
        val flexPatterns = explicitNamesToScrub
            .map { CanonicalJson.normalizeNfc(it).trim() }
            .filter { it.length >= 2 }
            .distinctBy { it.replace(INLINE_WS_RX, "") }
            .sortedByDescending { it.replace(INLINE_WS_RX, "").length }
            .map { name -> name to buildFlexibleNameRegex(name) }

        val (scrubbed, r1) = runPiiScrubPasses(normalized, flexPatterns)
        // Neutralize CSV formula injection after PII placeholder expansion so cells at maxCellChars
        // never fail on synthetic placeholder/apostrophe length expansion.
        val safeCell = CsvSecuritySanitizer.neutralizeCell(scrubbed, maxOf(maxCellChars, scrubbed.length))
        if (!safeCell.wasNeutralized) {
            return safeCell.sanitized to r1
        }
        // Re-run scrub if control-char flattening in neutralizeCell exposed an adjacent PII pattern.
        val (reScrubbed, r2) = runPiiScrubPasses(safeCell.sanitized, flexPatterns)
        val finalCell = CsvSecuritySanitizer.neutralizeCell(reScrubbed, maxOf(maxCellChars, reScrubbed.length))
        return finalCell.sanitized to (r1 + r2)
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
     * patterns, zero residual official-name patterns (all forms), and zero surviving explicit names
     * (including flexible-space variants).
     */
    fun assertZeroPiiLeak(
        sanitizedFields: Map<String, String>,
        forbiddenExplicitNames: Set<String> = emptySet(),
    ) {
        val explicitMatchers = forbiddenExplicitNames
            .map { CanonicalJson.normalizeNfc(it).trim() }
            .filter { it.length >= 2 }
            .distinctBy { it.replace(INLINE_WS_RX, "") }
            .map { name -> name to buildFlexibleNameRegex(name) }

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
            for (m in NAMES_PAREN_TITLE_RX.findAll(v)) {
                if (isPlausibleNameList(m.groupValues[1])) {
                    throw Layer0Error("ERR_PII_NAME_LEAK", "Name(Title) official pattern survived sanitization in field '$normKey'")
                }
            }
            for (m in TITLE_PAREN_NAMES_RX.findAll(v)) {
                if (isPlausibleNameList(m.groupValues[2])) {
                    throw Layer0Error("ERR_PII_NAME_LEAK", "Title(Name) official pattern survived sanitization in field '$normKey'")
                }
            }
            for (m in NAME_BEFORE_TITLE_RX.findAll(v)) {
                if (isPlausibleNameList(m.groupValues[1])) {
                    throw Layer0Error("ERR_PII_NAME_LEAK", "Name-before-title official pattern survived sanitization in field '$normKey'")
                }
            }
            for (m in NAME_GLUED_BEFORE_TITLE_RX.findAll(v)) {
                if (isPlausibleKoreanName(m.groupValues[1])) {
                    throw Layer0Error("ERR_PII_NAME_LEAK", "Glued official name survived sanitization in field '$normKey'")
                }
            }
            for (m in TITLE_BEFORE_NAMES_RX.findAll(v)) {
                if (isPlausibleNameList(m.groupValues[3])) {
                    throw Layer0Error("ERR_PII_NAME_LEAK", "Title-before-name official pattern survived sanitization in field '$normKey'")
                }
            }
            for (m in NAME_WITH_GROUP_SUFFIX_RX.findAll(v)) {
                if (isPlausibleKoreanName(m.groupValues[1])) {
                    throw Layer0Error("ERR_PII_NAME_LEAK", "Group-suffixed official name survived sanitization in field '$normKey'")
                }
            }
            for ((name, flexRx) in explicitMatchers) {
                val leaked = if (flexRx != null) flexRx.containsMatchIn(v) else v.contains(name)
                if (leaked) {
                    throw Layer0Error("ERR_PII_NAME_LEAK", "Dropped official name leaked in field '$normKey'")
                }
            }
        }
    }
}
