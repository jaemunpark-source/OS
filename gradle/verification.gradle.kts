import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.io.File
import java.time.Instant
import javax.xml.parsers.DocumentBuilderFactory
import org.gradle.api.GradleException
import org.gradle.api.tasks.testing.Test
import org.w3c.dom.Element

subprojects {
    tasks.withType<Test>().configureEach {
        outputs.cacheIf("Live PG18 integration tests depend on external DB state") { false }
        outputs.upToDateWhen { false }
    }
}

val repoRoot: File = layout.projectDirectory.asFile
val ignoredBuildDirs = setOf(".git", ".gradle", "build", ".pgdata", ".idea", ".vscode")

fun maskKotlinStringsAndComments(src: String): String {
    val out = StringBuilder(src.length)
    var i = 0
    val n = src.length
    while (i < n) {
        val c = src[i]
        if (c == '/' && i + 1 < n && src[i + 1] == '/') {
            while (i < n && src[i] != '\n') {
                out.append(' ')
                i++
            }
        } else if (c == '/' && i + 1 < n && src[i + 1] == '*') {
            var depth = 1
            out.append("  ")
            i += 2
            while (i < n && depth > 0) {
                if (src[i] == '/' && i + 1 < n && src[i + 1] == '*') {
                    depth++
                    out.append("  ")
                    i += 2
                } else if (src[i] == '*' && i + 1 < n && src[i + 1] == '/') {
                    depth--
                    out.append("  ")
                    i += 2
                } else {
                    out.append(if (src[i] == '\n') '\n' else ' ')
                    i++
                }
            }
        } else if (i + 2 < n && src[i] == '"' && src[i + 1] == '"' && src[i + 2] == '"') {
            out.append("   ")
            i += 3
            while (i < n && !(i + 2 < n && src[i] == '"' && src[i + 1] == '"' && src[i + 2] == '"')) {
                out.append(if (src[i] == '\n') '\n' else ' ')
                i++
            }
            if (i < n) {
                out.append("   ")
                i += 3
            }
        } else if (c == '"') {
            out.append('"')
            i++
            while (i < n && src[i] != '"') {
                if (src[i] == '\\' && i + 1 < n) {
                    out.append("  ")
                    i += 2
                } else {
                    out.append(if (src[i] == '\n') '\n' else ' ')
                    i++
                }
            }
            if (i < n) {
                out.append('"')
                i++
            }
        } else if (c == '\'') {
            out.append('\'')
            i++
            while (i < n && src[i] != '\'') {
                if (src[i] == '\\' && i + 1 < n) {
                    out.append("  ")
                    i += 2
                } else {
                    out.append(' ')
                    i++
                }
            }
            if (i < n) {
                out.append('\'')
                i++
            }
        } else {
            out.append(c)
            i++
        }
    }
    return out.toString()
}

fun findMatchingBraceIndex(txt: String, openIdx: Int): Int {
    var depth = 0
    for (j in openIdx until txt.length) {
        when (txt[j]) {
            '{' -> depth++
            '}' -> {
                depth--
                if (depth == 0) return j
            }
        }
    }
    return -1
}

fun parseSettingsModules(root: File): List<String> {
    val settingsFile = File(root, "settings.gradle.kts")
    if (!settingsFile.exists()) return emptyList()
    return Regex(""":([a-zA-Z0-9_-]+)""")
        .findAll(settingsFile.readText())
        .map { it.groupValues[1] }
        .toList()
}

@Suppress("UNCHECKED_CAST")
fun parseJsonObject(file: File): Map<String, Any?> {
    val parsed = JsonSlurper().parseText(file.readText())
    return parsed as? Map<String, Any?>
        ?: throw GradleException("Expected JSON object at ${file.name}")
}

fun stripCommentsPreservingLineNumbers(src: String, isSql: Boolean): String {
    val out = StringBuilder(src.length)
    var i = 0
    val n = src.length
    while (i < n) {
        val c = src[i]
        if (isSql) {
            if (i + 1 < n && c == '-' && src[i + 1] == '-') {
                while (i < n && src[i] != '\n') {
                    out.append(' ')
                    i++
                }
            } else if (i + 1 < n && c == '/' && src[i + 1] == '*') {
                out.append("  ")
                i += 2
                while (i < n && !(i + 1 < n && src[i] == '*' && src[i + 1] == '/')) {
                    out.append(if (src[i] == '\n') '\n' else ' ')
                    i++
                }
                if (i < n) {
                    out.append("  ")
                    i += 2
                }
            } else if (c == '\'') {
                out.append('\'')
                i++
                while (i < n) {
                    if (src[i] == '\'' && i + 1 < n && src[i + 1] == '\'') {
                        out.append("''")
                        i += 2
                    } else if (src[i] == '\'') {
                        out.append('\'')
                        i++
                        break
                    } else {
                        out.append(src[i])
                        i++
                    }
                }
            } else {
                out.append(c)
                i++
            }
        } else {
            if (i + 1 < n && c == '/' && src[i + 1] == '/') {
                while (i < n && src[i] != '\n') {
                    out.append(' ')
                    i++
                }
            } else if (i + 1 < n && c == '/' && src[i + 1] == '*') {
                var depth = 1
                out.append("  ")
                i += 2
                while (i < n && depth > 0) {
                    if (i + 1 < n && src[i] == '/' && src[i + 1] == '*') {
                        depth++
                        out.append("  ")
                        i += 2
                    } else if (i + 1 < n && src[i] == '*' && src[i + 1] == '/') {
                        depth--
                        out.append("  ")
                        i += 2
                    } else {
                        out.append(if (src[i] == '\n') '\n' else ' ')
                        i++
                    }
                }
            } else if (i + 2 < n && c == '"' && src[i + 1] == '"' && src[i + 2] == '"') {
                out.append("\"\"\"")
                i += 3
                while (i < n && !(i + 2 < n && src[i] == '"' && src[i + 1] == '"' && src[i + 2] == '"')) {
                    out.append(src[i])
                    i++
                }
                if (i < n) {
                    out.append("\"\"\"")
                    i += 3
                }
            } else if (c == '"') {
                out.append('"')
                i++
                while (i < n && src[i] != '"') {
                    if (src[i] == '\\' && i + 1 < n) {
                        out.append(src[i]).append(src[i + 1])
                        i += 2
                    } else {
                        out.append(src[i])
                        i++
                    }
                }
                if (i < n) {
                    out.append('"')
                    i++
                }
            } else if (c == '\'') {
                out.append('\'')
                i++
                while (i < n && src[i] != '\'') {
                    if (src[i] == '\\' && i + 1 < n) {
                        out.append(src[i]).append(src[i + 1])
                        i += 2
                    } else {
                        out.append(src[i])
                        i++
                    }
                }
                if (i < n) {
                    out.append('\'')
                    i++
                }
            } else {
                out.append(c)
                i++
            }
        }
    }
    return out.toString()
}

fun findSilentCatchViolations(rel: String, raw: String): List<String> {
    val hits = mutableListOf<String>()
    val masked = maskKotlinStringsAndComments(raw)
    val catchRx = Regex("""\bcatch\s*\([^)]*\)\s*\{""")
    val validCatchTokens = listOf(
        "throw ", "throw\n", ".add(", "rollback", "return ", "return\n", "continue",
        "false", "blockDecision", "MemoryWriteGateDecision", "Sw01VerificationReport",
        "out.println", "try {", "try{",
    )
    for (m in catchRx.findAll(masked)) {
        val openIdx = m.range.last
        val closeIdx = findMatchingBraceIndex(masked, openIdx)
        if (closeIdx < 0) continue
        val bodyMasked = masked.substring(openIdx + 1, closeIdx).trim()
        val lineNo = raw.substring(0, m.range.first).count { it == '\n' } + 1
        if (bodyMasked.isEmpty() || validCatchTokens.none { bodyMasked.contains(it) }) {
            hits.add("$rel:L$lineNo:SILENT_CATCH")
        }
    }

    val rcRx = Regex("""\brunCatching\s*\{""")
    val validTailTokens = listOf(
        ".getOrThrow", ".getOrElse", ".getOrDefault", ".isFailure", ".isSuccess",
        ".onFailure", "?:", "?.let",
    )
    val validCleanupBodies = listOf("rollback()", "isReadOnly = false", "UUID.fromString", "ZoneId.of")
    for (m in rcRx.findAll(masked)) {
        val openIdx = m.range.last
        val closeIdx = findMatchingBraceIndex(masked, openIdx)
        if (closeIdx < 0) continue
        val bodyMasked = masked.substring(openIdx + 1, closeIdx).trim()
        val tailMasked = masked.substring(closeIdx + 1, minOf(masked.length, closeIdx + 160))
        val prefixMasked = masked.substring(maxOf(0, m.range.first - 40), m.range.first)
        val ok = validTailTokens.any { tailMasked.contains(it) } ||
            (prefixMasked.contains("return ") && tailMasked.contains(".getOrNull")) ||
            validCleanupBodies.any { bodyMasked.contains(it) }
        if (!ok) {
            val lineNo = raw.substring(0, m.range.first).count { it == '\n' } + 1
            hits.add("$rel:L$lineNo:UNHANDLED_RUNCATCHING")
        }
    }
    return hits
}

fun findFloatMoneyViolations(rel: String, mod: String, raw: String): List<String> {
    val hits = mutableListOf<String>()
    val masked = maskKotlinStringsAndComments(raw)
    val floatRx = Regex("""\b(Float|Double|BigDecimal|DoubleArray|FloatArray|toFloat|toDouble)\b""")
    val typeCheckRx = Regex("""\bis\s+(?:java\.math\.)?(?:Float|Double|BigDecimal)\b""")
    val importBdRx = Regex("""^\s*import\s+java\.math\.BigDecimal\s*$""")
    val moneyIdRx = Regex(
        """\b(?:amount|money|won|krw|usd|fee|price|cost|tax|rate|qty|quantity|cap|balance|limit|budget|margin|vat|wht|minor|total)[A-Za-z0-9_]*\b""",
        RegexOption.IGNORE_CASE,
    )
    val lines = masked.lines()
    val hasNonGuardBigDecimal = lines.any { l ->
        !importBdRx.matches(l) && Regex("""\bBigDecimal\b""").containsMatchIn(typeCheckRx.replace(l, ""))
    }
    for ((idx, line) in lines.withIndex()) {
        if (importBdRx.matches(line) && !hasNonGuardBigDecimal) continue
        val cleaned = typeCheckRx.replace(line, "")
        if (!floatRx.containsMatchIn(cleaned)) continue
        if (rel == "core-layer0/src/main/kotlin/kr/ai/os/core/WriteGate.kt" &&
            (line.contains("executionTimeMs") || line.contains("execMs"))
        ) {
            continue
        }
        if (rel == "core-layer0/src/main/kotlin/kr/ai/os/core/CardRenderSanitizer.kt" &&
            line.contains("printable")
        ) {
            continue
        }
        if (mod == "memory-engine" && !moneyIdRx.containsMatchIn(cleaned)) continue
        hits.add("$rel:L${idx + 1}:FLOAT_IN_KOTLIN")
    }
    return hits
}

fun maskSqlCommentsAndStrings(sql: String): String {
    val out = StringBuilder(sql.length)
    var i = 0
    val n = sql.length
    while (i < n) {
        if (i + 1 < n && sql[i] == '-' && sql[i + 1] == '-') {
            while (i < n && sql[i] != '\n') {
                out.append(' ')
                i++
            }
        } else if (i + 1 < n && sql[i] == '/' && sql[i + 1] == '*') {
            out.append("  ")
            i += 2
            while (i < n && !(i + 1 < n && sql[i] == '*' && sql[i + 1] == '/')) {
                out.append(if (sql[i] == '\n') '\n' else ' ')
                i++
            }
            if (i < n) {
                out.append("  ")
                i += 2
            }
        } else if (sql[i] == '\'') {
            out.append('\'')
            i++
            while (i < n) {
                if (sql[i] == '\'' && i + 1 < n && sql[i + 1] == '\'') {
                    out.append("  ")
                    i += 2
                } else if (sql[i] == '\'') {
                    out.append('\'')
                    i++
                    break
                } else {
                    out.append(if (sql[i] == '\n') '\n' else ' ')
                    i++
                }
            }
        } else {
            out.append(sql[i])
            i++
        }
    }
    return out.toString()
}

fun extractCreateTableBlocks(sqlText: String): List<Pair<String, String>> {
    val masked = maskSqlCommentsAndStrings(sqlText)
    val hdrRx = Regex("""CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+([a-zA-Z0-9_.]+)\s*\(""", RegexOption.IGNORE_CASE)
    val blocks = mutableListOf<Pair<String, String>>()
    for (m in hdrRx.findAll(masked)) {
        val tbl = m.groupValues[1]
        val openParen = m.range.last
        var depth = 0
        var closeParen = -1
        for (j in openParen until masked.length) {
            when (masked[j]) {
                '(' -> depth++
                ')' -> {
                    depth--
                    if (depth == 0) {
                        closeParen = j
                        break
                    }
                }
            }
        }
        if (closeParen > openParen) {
            blocks.add(tbl to sqlText.substring(openParen + 1, closeParen))
        }
    }
    return blocks
}

fun findSqlFloatColumnViolations(rel: String, sqlText: String): List<String> {
    val hits = mutableListOf<String>()
    val colFloatRx = Regex("""\b(FLOAT|FLOAT4|FLOAT8|REAL|DOUBLE\s+PRECISION|NUMERIC|DECIMAL)\b""", RegexOption.IGNORE_CASE)
    for ((tbl, body) in extractCreateTableBlocks(sqlText)) {
        val cleanBody = maskSqlCommentsAndStrings(body)
        for (line in cleanBody.lines()) {
            if (colFloatRx.containsMatchIn(line)) {
                if (rel == "memory-engine/src/main/resources/sql/schema_memory_v1.sql" &&
                    line.contains("embedding") && line.contains("DOUBLE PRECISION[]")
                ) {
                    continue
                }
                hits.add("$rel:$tbl:FLOAT_COLUMN")
            }
        }
    }
    val maskedSql = maskSqlCommentsAndStrings(sqlText)
    val alterHeaderRx = Regex("""^\s*ALTER\s+TABLE(?:\s+IF\s+EXISTS)?\s+([a-zA-Z0-9_."]+)([\s\S]*)""", RegexOption.IGNORE_CASE)
    val alterColRx = Regex(
        """\b(?:ADD(?:\s+COLUMN)?(?:\s+IF\s+NOT\s+EXISTS)?\s+[a-zA-Z0-9_."]+|ALTER(?:\s+COLUMN)?\s+[a-zA-Z0-9_."]+\s+(?:SET\s+DATA\s+)?TYPE)\s+([^\n,;]+)""",
        RegexOption.IGNORE_CASE,
    )
    for (stmt in maskedSql.split(';')) {
        val m = alterHeaderRx.find(stmt) ?: continue
        val tbl = m.groupValues[1]
        val tail = m.groupValues[2]
        for (cm in alterColRx.findAll(tail)) {
            if (colFloatRx.containsMatchIn(cm.groupValues[1])) {
                hits.add("$rel:$tbl:FLOAT_COLUMN_ALTER")
            }
        }
    }
    return hits
}

fun findSqlGovernanceViolations(rel: String, text: String, isSql: Boolean): List<String> {
    val hits = mutableListOf<String>()
    val sep = if (isSql) """[^;']""" else """[^;"]"""
    val badRoleGrantRx = Regex(
        """\bGRANT\s+($sep*?)\s+(?:ON\b$sep*?\s+)?\bTO\s+(?:PUBLIC|l0_pack_reader|l0_auditor_readonly)\b""",
        RegexOption.IGNORE_CASE,
    )
    val writePrivRx = Regex("""\b(?:INSERT|UPDATE|DELETE|CREATE|TRUNCATE|TRIGGER|ALL(?:\s+PRIVILEGES)?)\b""", RegexOption.IGNORE_CASE)
    val badTempGrantRx = Regex(
        """\bGRANT\s+TEMP\b$sep*?\bTO\s+(?:PUBLIC|l0_auditor_readonly)\b""",
        RegexOption.IGNORE_CASE,
    )
    val deleteGrantRx = Regex("""\bGRANT\s+($sep*?)\s+ON\b($sep*?)\bTO\b""", RegexOption.IGNORE_CASE)
    val deleteOrAllPrivRx = Regex("""\b(?:DELETE|ALL(?:\s+PRIVILEGES)?)\b""", RegexOption.IGNORE_CASE)
    val erasureTargetRx = Regex(
        """^\s*(?:TABLE\s+)?(?:pii_vault\."?[a-zA-Z0-9_]+"?|brain\."?[a-zA-Z0-9_]+"?|(?:"?public"?\.)?"?(?:staged_proposal|brain_[a-zA-Z0-9_]+)"?|ALL\s+TABLES\s+IN\s+SCHEMA\s+(?:pii_vault|brain))\s*$""",
        RegexOption.IGNORE_CASE,
    )
    val partitionedFkRx = Regex("""REFERENCES\s+(?:public\.)?(event|ledger_leg|lot_genealogy)\s*\(([^)]+)\)""", RegexOption.IGNORE_CASE)
    val runtimeDdlRx = Regex("""\b(?:CREATE\s+TABLE|ALTER\s+TABLE|LOCK\s+TABLE)\b""", RegexOption.IGNORE_CASE)

    val strippedComments = stripCommentsPreservingLineNumbers(text, isSql)
    val scanText = if (isSql) {
        strippedComments
    } else {
        strippedComments.replace(Regex("\"\\s*\\+\\s*(\\r?\\n)?\\s*\"")) { mr ->
            mr.groupValues[1]
        }
    }

    for (m in badRoleGrantRx.findAll(scanText)) {
        if (writePrivRx.containsMatchIn(m.groupValues[1])) {
            val lineNo = scanText.substring(0, m.range.first).count { it == '\n' } + 1
            hits.add("$rel:L$lineNo:PRIVILEGE_ESCALATION_GRANT")
        }
    }
    for (m in badTempGrantRx.findAll(scanText)) {
        val lineNo = scanText.substring(0, m.range.first).count { it == '\n' } + 1
        hits.add("$rel:L$lineNo:PRIVILEGE_ESCALATION_GRANT")
    }
    for (m in deleteGrantRx.findAll(scanText)) {
        if (deleteOrAllPrivRx.containsMatchIn(m.groupValues[1])) {
            val targetClause = m.groupValues[2].trim()
            if (!erasureTargetRx.matches(targetClause)) {
                val lineNo = scanText.substring(0, m.range.first).count { it == '\n' } + 1
                hits.add("$rel:L$lineNo:FORBIDDEN_DELETE_GRANT")
            }
        }
    }
    if (!isSql) {
        for ((idx, clean) in strippedComments.lines().withIndex()) {
            if (runtimeDdlRx.containsMatchIn(clean)) {
                val isBootstrap = rel.endsWith("Bootstrap.kt") || rel.endsWith("Module.kt") || rel.endsWith("DatabasePool.kt")
                if (!isBootstrap) {
                    hits.add("$rel:L${idx + 1}:HOT_PATH_RUNTIME_DDL")
                }
            }
        }
    }

    if (isSql) {
        for (m in partitionedFkRx.findAll(strippedComments)) {
            val cols = m.groupValues[2].lowercase()
            if (!cols.contains("entity_id") || !cols.contains("attributed_period")) {
                hits.add("$rel:SINGLE_COL_FK_TO_PARTITIONED:${m.groupValues[1]}")
            }
        }
    }
    return hits
}

tasks.register("auditGateIntegrity") {
    group = "verification"
    description = "B3 gate integrity: blocks disabled tests, soft-fail build flags, enforces minimum test counts, zero empty suites"
    doLast {
        val hits = mutableListOf<String>()
        val testDisableRx = Regex("""@Disab""" + """led|@Ign""" + """ore|enabled\s*=\s*fa""" + """lse|Assume\.""" + """assume|Skip""" + """Exception""")
        val gradleDisableRx = Regex("""ignoreFail""" + """ures\s*=\s*true|isFailOnNoMatchingTests\s*=\s*fa""" + """lse|continue-""" + """on-error:\s*true|\|\|\s*tr""" + """ue""")

        val modules = parseSettingsModules(repoRoot)
        val registryFile = File(repoRoot, "contracts/module_registry.json")
        if (!registryFile.exists()) {
            throw GradleException("Missing contracts/module_registry.json required for gate integrity check")
        }
        val registry = parseJsonObject(registryFile)
        @Suppress("UNCHECKED_CAST")
        val liveModules = (registry["live_modules"] as List<Map<String, Any?>>)
        val minTotalByDir = liveModules.associate { (it["directory"] as String) to (it["min_total_tests"] as Number).toInt() }
        val minIntegByDir = liveModules.associate { (it["directory"] as String) to (it["min_integration_tests"] as Number).toInt() }

        val testCountRx = Regex("""@Test\b""")
        for (mod in modules) {
            val testDir = File(repoRoot, "$mod/src/test")
            var totalTests = 0
            var integTests = 0
            if (testDir.exists()) {
                testDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { f ->
                    val rel = f.relativeTo(repoRoot).path
                    val text = f.readText()
                    val masked = maskKotlinStringsAndComments(text)
                    val count = testCountRx.findAll(masked).count()
                    totalTests += count
                    if (!f.name.endsWith("StubTest.kt")) integTests += count
                    for ((idx, line) in masked.lines().withIndex()) {
                        if (testDisableRx.containsMatchIn(line)) {
                            hits.add("$rel:L${idx + 1}:DISABLED_TEST")
                        }
                    }
                }
            }
            if (totalTests == 0) hits.add("$mod:EMPTY_TEST_SUITE")
            val minT = minTotalByDir[mod] ?: 1
            val minI = minIntegByDir[mod] ?: 1
            if (totalTests < minT) hits.add("$mod:TEST_COUNT_BELOW_MIN($totalTests<$minT)")
            if (integTests < minI) hits.add("$mod:INTEG_TEST_COUNT_BELOW_MIN($integTests<$minI)")
        }

        repoRoot.walkTopDown()
            .onEnter { d -> d.name !in ignoredBuildDirs }
            .filter { it.isFile && (it.name.endsWith(".gradle.kts") || it.name.endsWith(".yml") || it.name.endsWith(".yaml") || it.extension == "sh") }
            .forEach { f ->
                val rel = f.relativeTo(repoRoot).path
                f.readLines().forEachIndexed { idx, line ->
                    if (gradleDisableRx.containsMatchIn(line)) {
                        val allowPgLocal = rel == "scripts/pg18_local.sh" && line.contains("\"\$0\" stop")
                        if (!allowPgLocal) {
                            hits.add("$rel:L${idx + 1}:SOFT_FAIL_BUILD_OR_CI")
                        }
                    }
                }
            }

        val rootBuild = File(repoRoot, "build.gradle.kts").readText()
        if (!rootBuild.contains("isFailOnNoMatchingTests = true") || !rootBuild.contains("useTestNG()")) {
            hits.add("build.gradle.kts:MISSING_TESTNG_FAIL_ON_NO_MATCHING_TESTS")
        }

        // Self-check negative probes
        if (!testDisableRx.containsMatchIn("@Dis" + "abled fun bad()") ||
            !gradleDisableRx.containsMatchIn("ignore" + "Failures = true")
        ) {
            throw GradleException("auditGateIntegrity self-check failed")
        }

        println("GATE_INTEGRITY_MODULES=${modules.size} VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) throw GradleException("Gate integrity violations: $hits")
    }
}

tasks.register("auditNoSilentCatches") {
    group = "verification"
    description = "B3 zero silent catches: brace-aware Kotlin catch/runCatching scanner over */src/main/**/*.kt"
    doLast {
        val hits = mutableListOf<String>()
        var scanned = 0
        for (mod in parseSettingsModules(repoRoot)) {
            val mainDir = File(repoRoot, "$mod/src/main/kotlin")
            if (!mainDir.exists()) continue
            mainDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { f ->
                scanned++
                val rel = f.relativeTo(repoRoot).path
                hits.addAll(findSilentCatchViolations(rel, f.readText()))
            }
        }
        val selfBad = findSilentCatchViolations(
            "SELF_PROBE.kt",
            """
            fun x() {
                try { a() } catch (e: Exception) {}
                try { b() } catch (e: Exception) { val z = 1 }
                runCatching { c() }
                try { d() } catch (e: Exception) { /* throw e */ }
                try { e() } catch (e: Exception) { val s = "return false" }
                runCatching { f() } /* .getOrThrow() */
            }
            """.trimIndent(),
        )
        if (selfBad.size != 6) {
            throw GradleException("auditNoSilentCatches self-check expected 6 failures, got: $selfBad")
        }
        println("NO_SILENT_CATCHES_FILES=$scanned VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) throw GradleException("Silent catch violations: $hits")
    }
}

tasks.register("auditNoFloatMoney") {
    group = "verification"
    description = "B3 zero floats on money/qty/tax/cap in Kotlin and SQL CREATE/ALTER TABLE columns"
    doLast {
        val hits = mutableListOf<String>()
        var scanned = 0
        for (mod in parseSettingsModules(repoRoot)) {
            val ktDir = File(repoRoot, "$mod/src/main/kotlin")
            if (ktDir.exists()) {
                ktDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { f ->
                    scanned++
                    hits.addAll(findFloatMoneyViolations(f.relativeTo(repoRoot).path, mod, f.readText()))
                }
            }
            val sqlDir = File(repoRoot, "$mod/src/main/resources/sql")
            if (sqlDir.exists()) {
                sqlDir.walkTopDown().filter { it.isFile && it.extension == "sql" }.forEach { f ->
                    scanned++
                    hits.addAll(findSqlFloatColumnViolations(f.relativeTo(repoRoot).path, f.readText()))
                }
            }
        }
        val ktSelf = findFloatMoneyViolations("PROBE.kt", "layer1-accounting", "val fee: Double = 1.5\nval arr = DoubleArray(2)")
        val sqlSelf = findSqlFloatColumnViolations("probe.sql", "CREATE TABLE t (amt NUMERIC); ALTER TABLE public.x ADD COLUMN fee FLOAT8;")
        if (ktSelf.size != 2 || sqlSelf.size != 2) {
            throw GradleException("auditNoFloatMoney self-check failed: kt=$ktSelf sql=$sqlSelf")
        }
        println("NO_FLOAT_MONEY_FILES=$scanned VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) throw GradleException("Float money violations: $hits")
    }
}

tasks.register("auditSqlGovernanceAndGrants") {
    group = "verification"
    description = "B3 SQL grant & partitioning hygiene: blocks PUBLIC/reader write grants, non-erasure DELETE grants, single-col partition FKs, hot-path DDL"
    doLast {
        val hits = mutableListOf<String>()
        var scanned = 0
        for (mod in parseSettingsModules(repoRoot)) {
            val mainDir = File(repoRoot, "$mod/src/main")
            if (!mainDir.exists()) continue
            mainDir.walkTopDown().filter { it.isFile && (it.extension == "sql" || it.extension == "kt") }.forEach { f ->
                scanned++
                val rel = f.relativeTo(repoRoot).path
                hits.addAll(findSqlGovernanceViolations(rel, f.readText(), f.extension == "sql"))
            }
        }
        val s1 = findSqlGovernanceViolations("probe/TestModule.kt", """st.execute("GRANT DELETE ON ALL TABLES IN SCHEMA gateway TO gw_writer")""", false)
        val s2 = findSqlGovernanceViolations("probe/schema.sql", "CREATE TABLE x (ev UUID REFERENCES public.event(event_id));", true)
        val s3 = findSqlGovernanceViolations("probe/Service.kt", """conn.createStatement().execute("CREATE TABLE bad (id INT)")""", false)
        val s4 = findSqlGovernanceViolations("probe/Multi.sql", "GRANT DELETE\n  ON public.event\n  TO brain_svc;", true)
        val s5 = findSqlGovernanceViolations("probe/All.sql", "GRANT ALL ON public.event TO app_writer;", true)
        val s6 = findSqlGovernanceViolations("probe/GrantModule.kt", """st.execute("GRANT DELETE ON TABLE public.event TO brain_writer")""", false)
        if (listOf(s1, s2, s3, s4, s5, s6).any { it.isEmpty() }) {
            throw GradleException("auditSqlGovernanceAndGrants self-check failed: $s1 $s2 $s3 $s4 $s5 $s6")
        }
        val sOk = findSqlGovernanceViolations("probe/Erasure.sql", "GRANT DELETE ON TABLE pii_vault.dek TO l0_core_writer;", true)
        if (sOk.isNotEmpty()) {
            throw GradleException("auditSqlGovernanceAndGrants false positive on pii_vault erasure: $sOk")
        }
        println("SQL_GOVERNANCE_FILES=$scanned VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) throw GradleException("SQL governance/grant violations: $hits")
    }
}

tasks.register("auditModelResidencyAndTelemetry") {
    group = "verification"
    description = "B3 model residency & telemetry wall: blocks CN/Upstage models, non-Seoul endpoints, surveillance keys, US logging SaaS, stateful APIs, TLS<1.3"
    doLast {
        val modelTokens = "qw" + "en|" + "gl" + "m|" + "deep" + "seek|" + "ki" + "mi|" + "moon" + "shot|" +
            "bai" + "chuan|" + "mini" + "max|" + "dou" + "bao|" + "ern" + "ie|" +
            "joey" + "-1|joey" + "1|cl" + "ef|swe" + "-1\\.7|swe" + "1\\.7|swe" + "-2|swe" + "2|up" + "stage|solar" + "-pro"
        val endpointTokens = "us-" + "east-|us-" + "west-|eu-" + "west-|eu-" + "central-|ap-" + "northeast-1|asia-" + "northeast1|ap" + "ac\\.|glo" + "bal\\."
        val survTokens = "dwell_" + "ms|review_" + "seconds|click_" + "latency|scroll_" + "pct|screen_" + "time|key" + "stroke_"
        val saasTokens = "lang" + "smith|data" + "dog|sent" + "ry\\.io|new" + "relic"
        val stateTokens = "/res" + "ponses|/thr" + "eads|/assis" + "tants|managed" + "-agents"
        val tlsTokens = "TLS" + "v1\\.2|TLS" + "v1\\.1|TLS" + "v1\\.0|SS" + "Lv3"
        val rx = Regex("($modelTokens|$endpointTokens|$survTokens|$saasTokens|$stateTokens|$tlsTokens)", RegexOption.IGNORE_CASE)

        val guardBlockFiles = setOf(
            "core-layer0/src/main/kotlin/kr/ai/os/core/CardRenderSanitizer.kt",
            "core-layer0/src/main/kotlin/kr/ai/os/core/DomainTypes.kt",
            "cpa-verifier/src/main/kotlin/kr/ai/os/cpa/Sw01CanonicalHash.kt",
            "memory-engine/src/main/kotlin/kr/ai/os/memory/MemoryGuards.kt",
            "model-gateway-harness/src/main/kotlin/kr/ai/os/gateway/HarnessProfile.kt",
            "model-gateway-harness/src/main/kotlin/kr/ai/os/gateway/TwoBoxTelemetryService.kt",
            "approval-desk/src/main/kotlin/kr/ai/os/approval/ApprovalDeskEngine.kt",
            "approval-desk/src/main/kotlin/kr/ai/os/approval/ApprovalGuards.kt",
            "model-gateway-harness/src/main/resources/sql/schema_gateway_v1.sql",
            "contracts/store3_telemetry_allowlist.json",
        )
        val allowedGuardDeclRx = Regex(
            """\bval\s+(?:SURVEILLANCE_KEYS|BANNED_CN_MODEL_TOKENS|FORBIDDEN_KEY_SUBSTRINGS|BANNED_MODEL_TOKENS|BANNED_COMPACT_TOKENS|BANNED_CN_AND_DERIVATIVE_COMPACT_TOKENS|BANNED_US_LOGGING_SAAS_TOKENS|FORBIDDEN_BOX2_KEY_SUBSTRINGS|EXTRA_BANNED_DERIVATIVES|PHASE2_HELD_KEYS)\b""",
        )

        fun collectAllowedGuardSpans(rel: String, noComments: String): List<IntRange> {
            val spans = mutableListOf<IntRange>()
            if (rel !in guardBlockFiles) return spans
            if (rel.endsWith(".sql")) {
                for (m in Regex("""!~\*?\s*'[^']*'""").findAll(noComments)) {
                    spans.add(m.range)
                }
                return spans
            }
            if (rel == "contracts/store3_telemetry_allowlist.json") {
                val m = Regex(""""banned_never_leave_seoul"\s*:\s*\{""").find(noComments)
                if (m != null) {
                    var depth = 0
                    var i = m.range.last
                    val n = noComments.length
                    var closeIdx = -1
                    while (i < n) {
                        val ch = noComments[i]
                        if (ch == '"') {
                            i++
                            while (i < n && noComments[i] != '"') {
                                if (noComments[i] == '\\' && i + 1 < n) i += 2 else i++
                            }
                            if (i < n) i++
                            continue
                        } else if (ch == '{') {
                            depth++
                        } else if (ch == '}') {
                            depth--
                            if (depth == 0) {
                                closeIdx = i
                                break
                            }
                        }
                        i++
                    }
                    if (closeIdx > m.range.last) spans.add(m.range.last..closeIdx)
                }
                return spans
            }
            for (m in allowedGuardDeclRx.findAll(noComments)) {
                val eqIdx = noComments.indexOf('=', m.range.last)
                if (eqIdx < 0) continue
                val openParen = noComments.indexOf('(', eqIdx)
                if (openParen < 0) continue
                var depth = 0
                var closeParen = -1
                var i = openParen
                val n = noComments.length
                while (i < n) {
                    val ch = noComments[i]
                    if (ch == '"') {
                        i++
                        while (i < n && noComments[i] != '"') {
                            if (noComments[i] == '\\' && i + 1 < n) i += 2 else i++
                        }
                        if (i < n) i++
                        continue
                    } else if (ch == '(') {
                        depth++
                    } else if (ch == ')') {
                        depth--
                        if (depth == 0) {
                            closeParen = i
                            break
                        }
                    }
                    i++
                }
                if (closeParen > openParen) {
                    spans.add(openParen..closeParen)
                }
            }
            if (rel.endsWith("CardRenderSanitizer.kt")) {
                Regex(""""MODEL_QWEN_DEEPSEEK"\s+to\s+Regex\([^\n]+\)""").findAll(noComments).forEach { spans.add(it.range) }
            }
            if (rel.endsWith("DomainTypes.kt")) {
                Regex("""if\s*\(\s*ks\s+in\s+SURVEILLANCE_KEYS\s*\|\|\s*ks\.startsWith\("keystroke_"\)""").findAll(noComments).forEach { spans.add(it.range) }
            }
            if (rel.endsWith("TwoBoxTelemetryService.kt")) {
                Regex("""kl\.contains\("screen_time"\)\s*\|\|\s*kl\.contains\("keystroke"\)""").findAll(noComments).forEach { spans.add(it.range) }
            }
            if (rel.endsWith("HarnessProfile.kt")) {
                val exactLit = """"A1/FB-1.6 banned Chinese open-weight, wrapped derivative, or Upstage model rejected: origin='${'$'}modelOrigin' snapshot='${'$'}modelSnapshotId'""""
                var pos = noComments.indexOf(exactLit)
                while (pos >= 0) {
                    spans.add(pos until (pos + exactLit.length))
                    pos = noComments.indexOf(exactLit, pos + exactLit.length)
                }
            }
            return spans
        }

        fun findResidencyViolations(rel: String, raw: String): List<String> {
            val cleaned = when {
                rel.endsWith(".kt") -> stripCommentsPreservingLineNumbers(raw, false)
                rel.endsWith(".sql") -> stripCommentsPreservingLineNumbers(raw, true)
                rel.endsWith(".yml") || rel.endsWith(".yaml") -> raw.lines().joinToString("\n") { l -> l.replace(Regex("""^\s*#.*$"""), "") }
                else -> raw
            }
            val allowSpans = collectAllowedGuardSpans(rel, cleaned)
            val fileHits = mutableListOf<String>()
            for (m in rx.findAll(cleaned)) {
                val isAllowed = allowSpans.any { span -> m.range.first in span && m.range.last in span }
                if (!isAllowed) {
                    val ln = cleaned.substring(0, m.range.first).count { it == '\n' } + 1
                    fileHits.add("$rel:L$ln:MODEL_OR_TELEMETRY_VIOLATION")
                }
            }
            return fileHits
        }

        val hits = mutableListOf<String>()
        var scanned = 0
        for (mod in parseSettingsModules(repoRoot)) {
            val mainDir = File(repoRoot, "$mod/src/main")
            if (mainDir.exists()) {
                mainDir.walkTopDown().filter { it.isFile && it.extension in setOf("kt", "sql", "yml", "yaml", "json") }.forEach { f ->
                    scanned++
                    val rel = f.relativeTo(repoRoot).path
                    hits.addAll(findResidencyViolations(rel, f.readText()))
                }
            }
            val modBuild = File(repoRoot, "$mod/build.gradle.kts")
            if (modBuild.exists()) {
                scanned++
                hits.addAll(findResidencyViolations("$mod/build.gradle.kts", modBuild.readText()))
            }
        }
        File(repoRoot, "contracts").listFiles()?.filter { it.isFile && it.extension == "json" }?.forEach { f ->
            scanned++
            val rel = f.relativeTo(repoRoot).path
            hits.addAll(findResidencyViolations(rel, f.readText()))
        }
        val rootBuildFile = File(repoRoot, "build.gradle.kts")
        if (rootBuildFile.exists()) {
            scanned++
            hits.addAll(findResidencyViolations("build.gradle.kts", rootBuildFile.readText()))
        }
        File(repoRoot, ".github/workflows").listFiles()?.filter { it.isFile && (it.extension == "yml" || it.extension == "yaml") }?.forEach { f ->
            scanned++
            hits.addAll(findResidencyViolations(f.relativeTo(repoRoot).path, f.readText()))
        }

        // Negative self-check probes proving spoofed guard comments/quotes inside guardBlockFiles and CI/build scripts FAIL
        val spoofQuote = findResidencyViolations(
            "core-layer0/src/main/kotlin/kr/ai/os/core/DomainTypes.kt",
            "package p\n\"https://us-" + "east-1.api.example.com\"",
        )
        val spoofComment = findResidencyViolations(
            "core-layer0/src/main/kotlin/kr/ai/os/core/DomainTypes.kt",
            "val ep = \"https://us-" + "east-1.api.example.com\" // BANNED_",
        )
        val spoofCi = findResidencyViolations(
            ".github/workflows/ci.yml",
            "env:\n  AWS_REGION: us-" + "east-1",
        )
        val spoofJson = findResidencyViolations(
            "contracts/store3_telemetry_allowlist.json",
            """{"allowed_keys": ["us-""" + """east-1"], "banned_never_leave_seoul": {}}""",
        )
        if (!rx.containsMatchIn("q" + "wen-3") || !rx.containsMatchIn("lang" + "smith") || !rx.containsMatchIn("TLS" + "v1.2") ||
            spoofQuote.isEmpty() || spoofComment.isEmpty() || spoofCi.isEmpty() || spoofJson.isEmpty()
        ) {
            throw GradleException("auditModelResidencyAndTelemetry self-check failed: q=$spoofQuote c=$spoofComment ci=$spoofCi j=$spoofJson")
        }
        println("MODEL_RESIDENCY_FILES=$scanned VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) throw GradleException("Model/residency/telemetry violations: $hits")
    }
}

tasks.register("auditInstructionHygieneAndStaleRefs") {
    group = "verification"
    description = "B3 instruction hygiene: blocks stale/retired refs, checks 9/9 module parity, enforces AGENTS.md & SKILL.md byte caps"
    doLast {
        val hits = mutableListOf<String>()
        val staleRx = Regex(
            """(Spec 4A v5\.1|Spec 4A v5\.0|read_access_head|Unified""" + """ Builder|<60s\s*RDS|57\.""" + """2%|20/""" + """80|Nov(?:ember)? 1\b(?!0).*Cut-?Over|Friend-""" + """ERP)""",
            RegexOption.IGNORE_CASE,
        )
        val stepCommentRx = Regex("""//\s*Step\s+[0-9]+:""")

        val scanRoots = listOf("AGENTS.md", "README.md", ".agents", "contracts") +
            parseSettingsModules(repoRoot).map { "$it/src" }
        var scanned = 0
        for (entry in scanRoots) {
            val target = File(repoRoot, entry)
            if (!target.exists()) continue
            val files = if (target.isFile) listOf(target) else target.walkTopDown().filter { it.isFile }.toList()
            for (f in files) {
                val rel = f.relativeTo(repoRoot).path
                if (rel.startsWith("docs/specs/")) continue
                if (f.extension !in setOf("md", "kt", "kts", "sql", "json", "yml", "yaml")) continue
                scanned++
                f.readLines().forEachIndexed { idx, line ->
                    if (staleRx.containsMatchIn(line)) {
                        val allowedLegacyNote = (rel == "core-layer0/src/main/resources/sql/schema_v52.sql" && line.contains("permanently removed")) ||
                            (rel == "core-layer0/src/test/kotlin/kr/ai/os/core/CoreLayer0Test.kt" && line.contains("pii_vault.read_access_head"))
                        if (!allowedLegacyNote) {
                            hits.add("$rel:L${idx + 1}:STALE_OR_RETIRED_REF")
                        }
                    }
                    if (f.extension == "kt" && rel.contains("/src/main/") && stepCommentRx.containsMatchIn(line)) {
                        hits.add("$rel:L${idx + 1}:NARRATING_STEP_COMMENT")
                    }
                }
            }
        }

        val agentsFile = File(repoRoot, "AGENTS.md")
        val skillFile = File(repoRoot, ".agents/skills/pstack-eng/SKILL.md")
        if (agentsFile.length() > 4500) hits.add("AGENTS.md:BYTE_CAP_EXCEEDED(${agentsFile.length()}>4500)")
        if (skillFile.length() > 4500) hits.add("SKILL.md:BYTE_CAP_EXCEEDED(${skillFile.length()}>4500)")

        val settingsMods = parseSettingsModules(repoRoot).toSet()
        val rootBuildText = File(repoRoot, "build.gradle.kts").readText()
        for (mod in settingsMods) {
            if (!rootBuildText.contains("\":$mod:check\"")) {
                hits.add("build.gradle.kts:MISSING_CHECK_DEPENDENCY_:$mod")
            }
        }
        val registryMods = (parseJsonObject(File(repoRoot, "contracts/module_registry.json"))["live_modules"] as List<*>)
            .map { ((it as Map<*, *>)["directory"] as String) }
            .toSet()
        if (settingsMods != registryMods) {
            hits.add("MODULE_PARITY_MISMATCH:settings=$settingsMods vs registry=$registryMods")
        }

        if (!staleRx.containsMatchIn("Spec 4A " + "v5.1")) {
            throw GradleException("auditInstructionHygieneAndStaleRefs self-check failed")
        }
        println("INSTRUCTION_HYGIENE_FILES=$scanned AGENTS_BYTES=${agentsFile.length()} SKILL_BYTES=${skillFile.length()} VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) throw GradleException("Instruction hygiene violations: $hits")
    }
}

tasks.register("auditCiOidcOnly") {
    group = "verification"
    description = "B3 FB-1.2 OIDC-only CI/CD: blocks permanent static cloud/deploy credentials in GitHub workflows"
    doLast {
        val hits = mutableListOf<String>()
        val staticCredRx = Regex("""AWS_ACCESS_""" + """KEY_ID|AWS_SECRET_""" + """ACCESS_KEY|AWS_SESSION_""" + """TOKEN|secrets\.AWS_|secrets\.DEPLOY_|secrets\.SSH_""")
        val wfDir = File(repoRoot, ".github/workflows")
        var scanned = 0
        if (wfDir.exists()) {
            wfDir.walkTopDown().filter { it.isFile && it.extension in setOf("yml", "yaml") }.forEach { f ->
                scanned++
                val rel = f.relativeTo(repoRoot).path
                f.readLines().forEachIndexed { idx, line ->
                    if (staticCredRx.containsMatchIn(line)) {
                        hits.add("$rel:L${idx + 1}:STATIC_DEPLOY_SECRET_FORBIDDEN")
                    }
                }
            }
        }
        if (!staticCredRx.containsMatchIn("AWS_SECRET_" + "ACCESS_KEY")) {
            throw GradleException("auditCiOidcOnly self-check failed")
        }
        println("CI_OIDC_FILES=$scanned VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) throw GradleException("CI OIDC-only violations: $hits")
    }
}

tasks.register("auditContractsRegistry") {
    group = "verification"
    description = "Validates contracts/ schemas, 13-module registry, BT-08 allowlist, 60-test release profiles, SQL unwind_manifest cross-check, and sealed eval isolation"
    doLast {
        val hits = mutableListOf<String>()
        val contractsDir = File(repoRoot, "contracts")
        val requiredFiles = listOf(
            "README.md",
            "module_registry.json",
            "store3_telemetry_allowlist.json",
            "release_profiles_60.json",
            "unwind_manifest.json",
            "sealed_evals_manifest.sha256",
        )
        for (rf in requiredFiles) {
            if (!File(contractsDir, rf).exists()) hits.add("MISSING_CONTRACT:$rf")
        }
        if (hits.isNotEmpty()) throw GradleException("Missing contract files: $hits")

        // 1. module_registry.json
        val modReg = parseJsonObject(File(contractsDir, "module_registry.json"))
        @Suppress("UNCHECKED_CAST")
        val liveMods = modReg["live_modules"] as List<Map<String, Any?>>
        @Suppress("UNCHECKED_CAST")
        val plannedMods = modReg["planned_modules"] as List<Map<String, Any?>>
        val settingsMods = parseSettingsModules(repoRoot).toSet()
        val liveDirs = liveMods.map { it["directory"] as String }.toSet()
        val expectedTotal = liveMods.size + plannedMods.size
        val declaredTotal = (modReg["total_modules"] as? Number)?.toInt()
        val declaredLive = (modReg["live_modules_count"] as? Number)?.toInt()
        val declaredPlanned = (modReg["planned_modules_count"] as? Number)?.toInt()
        if (liveMods.isEmpty() ||
            liveDirs.size != liveMods.size ||
            liveDirs != settingsMods ||
            declaredTotal == null || declaredTotal != expectedTotal ||
            declaredLive == null || declaredLive != liveMods.size ||
            declaredPlanned == null || declaredPlanned != plannedMods.size
        ) {
            hits.add(
                "MODULE_REGISTRY_COUNTS_INVALID(live=${liveMods.size}/$declaredLive,planned=${plannedMods.size}/$declaredPlanned,total=$declaredTotal,liveUniqueDirs=${liveDirs.size},settings=${settingsMods.size})",
            )
        }
        val allRegisteredGradlePaths = (liveMods + plannedMods).map { it["gradle_path"] as String }.toSet()
        if (allRegisteredGradlePaths.size != expectedTotal) {
            hits.add("MODULE_REGISTRY_DUPLICATE_GRADLE_PATH(unique=${allRegisteredGradlePaths.size},expected=$expectedTotal)")
        }

        // 1b. Enforce disjoint table_write_ownership across live modules (ONLY named post-Serial-#2 parallel Lane 4/5 transitional overlaps allowed; ZERO for :approval-desk).
        val transitionalRegistryOverlaps: Map<String, Set<String>> = mapOf(
            "public.record_link" to setOf(":core-layer0", ":layer1-accounting"),
            "public.leg_settlement_alloc" to setOf(":core-layer0", ":layer1-accounting"),
            "public.outbound_dispatch_outbox" to setOf(":core-layer0", ":layer1-accounting"),
            "public.staged_proposal" to setOf(":core-layer0", ":layer1-accounting"),
            "public.mirror_sync_watermark" to setOf(":core-layer0", ":onboarding-sbs-ingest"),
        )
        fun findOwnershipOverlaps(mods: List<Map<String, Any?>>): List<String> {
            val ownersByTable = linkedMapOf<String, MutableList<String>>()
            val err = mutableListOf<String>()
            for (m in mods) {
                val gp = m["gradle_path"] as String
                @Suppress("UNCHECKED_CAST")
                val tbls = (m["table_write_ownership"] as? List<*>)?.map { it.toString().lowercase() } ?: emptyList()
                for (t in tbls) {
                    if (gp == ":approval-desk" && !t.startsWith("approval_desk.")) {
                        err.add("APPROVAL_DESK_FOREIGN_OWNERSHIP_CLAIM:$t")
                    }
                    ownersByTable.computeIfAbsent(t) { mutableListOf() }.add(gp)
                }
            }
            for ((tbl, owners) in ownersByTable) {
                if (owners.size > 1) {
                    val allowed = transitionalRegistryOverlaps[tbl]
                    if (allowed == null || owners.toSet() != allowed) {
                        err.add("NON_DISJOINT_TABLE_WRITE_OWNERSHIP:$tbl:owners=$owners")
                    }
                }
            }
            return err
        }
        hits.addAll(findOwnershipOverlaps(liveMods))
        val ownershipSelfProbe = findOwnershipOverlaps(
            listOf(
                mapOf("gradle_path" to ":core-layer0", "table_write_ownership" to listOf("public.quota_policy")),
                mapOf("gradle_path" to ":approval-desk", "table_write_ownership" to listOf("public.quota_policy", "brain.memory_docs")),
            ),
        )
        if (ownershipSelfProbe.size < 2) {
            throw GradleException("auditContractsRegistry disjoint ownership self-check failed: $ownershipSelfProbe")
        }

        // 2. store3_telemetry_allowlist.json
        val store3 = parseJsonObject(File(contractsDir, "store3_telemetry_allowlist.json"))
        if (store3["opt_in_allowed"] != false) hits.add("BT08_OPT_IN_MUST_BE_FALSE")
        @Suppress("UNCHECKED_CAST")
        val fiveBuckets = store3["five_token_buckets_fb18"] as List<String>
        if (fiveBuckets.size != 5) hits.add("BT08_FIVE_BUCKETS_MISMATCH")

        // 3. release_profiles_60.json (immutable contract-only spec + per-test Green-Zone bindings)
        val rp = parseJsonObject(File(contractsDir, "release_profiles_60.json"))
        if (rp["contract_only"] != true) {
            hits.add("RELEASE_PROFILES_MUST_BE_CONTRACT_ONLY")
        }
        if (rp.containsKey("initial_status_invariant")) {
            hits.add("RELEASE_PROFILES_LEGACY_STATUS_INVARIANT_FORBIDDEN")
        }
        @Suppress("UNCHECKED_CAST")
        val profiles = rp["profiles"] as List<Map<String, Any?>>
        val declaredProfiles = (rp["total_profiles"] as? Number)?.toInt()
        if (profiles.isEmpty() || declaredProfiles == null || profiles.size != declaredProfiles) {
            hits.add("RELEASE_PROFILES_COUNT_MISMATCH(actual=${profiles.size},declared=$declaredProfiles)")
        }
        val seenProfileIds = mutableSetOf<String>()
        val seenIds = mutableSetOf<String>()
        val testOwnerModules = mutableMapOf<String, Set<String>>()
        val allowedExpectedGates = setOf("REQUIRED_PASS", "DISABLED_VERIFIED")
        fun validateReleaseContractTestEntry(t: Map<String, Any?>): List<String> {
            val errs = mutableListOf<String>()
            val tid = t["id"] as? String ?: ""
            if (tid.isBlank()) errs.add("INVALID_RELEASE_TEST_ID")
            if (t.containsKey("status")) {
                errs.add("MUTABLE_STATUS_FORBIDDEN_IN_CONTRACT:$tid")
            }
            val expectedGate = t["expected_gate"] as? String ?: ""
            if (expectedGate !in allowedExpectedGates) {
                errs.add("INVALID_RELEASE_EXPECTED_GATE:$tid:$expectedGate")
            }
            return errs
        }
        for (p in profiles) {
            val pid = p["profile_id"] as? String ?: ""
            if (pid.isBlank() || !seenProfileIds.add(pid)) {
                hits.add("INVALID_OR_DUPLICATE_PROFILE_ID:$pid")
            }
            @Suppress("UNCHECKED_CAST")
            val ownerMods = (p["owner_modules"] as? List<*>)?.map { it.toString() } ?: emptyList()
            for (om in ownerMods) {
                if (om !in allRegisteredGradlePaths) {
                    hits.add("RELEASE_PROFILE_UNKNOWN_OWNER:$pid:$om")
                }
            }
            @Suppress("UNCHECKED_CAST")
            val tests = p["tests"] as List<Map<String, Any?>>
            if (tests.isEmpty()) hits.add("EMPTY_RELEASE_PROFILE:$pid")
            for (t in tests) {
                val tid = t["id"] as? String ?: ""
                if (tid.isBlank() || !seenIds.add(tid)) hits.add("DUPLICATE_RELEASE_TEST_ID:$tid")
                hits.addAll(validateReleaseContractTestEntry(t))
                testOwnerModules[tid] = ownerMods.toSet()
            }
        }
        val declaredTests = (rp["total_tests_in_register"] as? Number)?.toInt()
        if (seenIds.isEmpty() || declaredTests == null || seenIds.size != declaredTests) {
            hits.add("RELEASE_REGISTER_TOTAL_MISMATCH(actual=${seenIds.size},declared=$declaredTests)")
        }
        val rpRaw = File(contractsDir, "release_profiles_60.json").readText()
        if (!rpRaw.contains("BT-02_image_pdf_ocr_intake") || !rpRaw.contains("DISABLED_VERIFIED") || !rpRaw.contains("fixed_assets")) {
            hits.add("RELEASE_PROFILES_MISSING_BT02_OR_BT05_DISABLED_VERIFIED")
        }

        // 3b. Validate per-test release-profile binding files (<module>/src/test/resources/release-profiles/T*.json)
        fun extractAnnotatedTestMethods(rawSource: String): Map<String, Set<String>> {
            val out = mutableMapOf<String, MutableSet<String>>()
            // Strip /* ... */ and // comments without losing track on nested Kotlin "${...}" templates
            val cleanedLines = mutableListOf<String>()
            var blockDepth = 0
            for (rawLine in rawSource.lines()) {
                val sb = StringBuilder(rawLine.length)
                var i = 0
                val n = rawLine.length
                while (i < n) {
                    if (blockDepth > 0) {
                        if (i + 1 < n && rawLine[i] == '/' && rawLine[i + 1] == '*') {
                            blockDepth++
                            i += 2
                        } else if (i + 1 < n && rawLine[i] == '*' && rawLine[i + 1] == '/') {
                            blockDepth--
                            i += 2
                        } else {
                            i++
                        }
                    } else if (i + 1 < n && rawLine[i] == '/' && rawLine[i + 1] == '/') {
                        break
                    } else if (i + 1 < n && rawLine[i] == '/' && rawLine[i + 1] == '*') {
                        blockDepth++
                        i += 2
                    } else {
                        sb.append(rawLine[i])
                        i++
                    }
                }
                cleanedLines.add(sb.toString())
            }

            val pkgRx = Regex("""^\s*package\s+([\w.]+)""")
            val topClassRx = Regex("""^(?:(?:public|internal|private|open|final|abstract)\s+)*class\s+(\w+)\b""")
            val testAnnRx = Regex("""^\s*@(?:org\.testng\.annotations\.|org\.junit\.jupiter\.api\.|kotlin\.test\.)?Test\b""")
            val funRx = Regex("""\bfun\s+(?:`([^`]+)`|(\w+))\s*\(""")
            val resetDeclRx = Regex("""^\s*(?:private|internal|public|protected|override|val|var|object|companion|class|interface|enum|data)\b""")

            var pkg = ""
            var currentFqcn: String? = null
            var pendingTest = false
            var annParenDepth = 0

            for (line in cleanedLines) {
                val trimmed = line.trim()
                if (pkg.isEmpty()) {
                    val pm = pkgRx.find(line)
                    if (pm != null) {
                        pkg = pm.groupValues[1]
                        continue
                    }
                }
                val cm = topClassRx.find(line)
                if (cm != null) {
                    val clsName = cm.groupValues[1]
                    currentFqcn = if (pkg.isNotEmpty()) "$pkg.$clsName" else clsName
                    pendingTest = false
                    annParenDepth = 0
                    continue
                }
                val activeCls = currentFqcn ?: continue
                if (testAnnRx.containsMatchIn(line)) {
                    pendingTest = true
                    val afterAnn = line.substring(testAnnRx.find(line)!!.range.last + 1)
                    annParenDepth = (afterAnn.count { it == '(' } - afterAnn.count { it == ')' }).coerceAtLeast(0)
                    val sameLineFun = funRx.find(line)
                    if (sameLineFun != null) {
                        val mname = sameLineFun.groupValues[1].ifEmpty { sameLineFun.groupValues[2] }
                        if (mname.isNotEmpty()) out.getOrPut(activeCls) { mutableSetOf() }.add(mname)
                        pendingTest = false
                        annParenDepth = 0
                    }
                    continue
                }
                if (!pendingTest) continue
                if (annParenDepth > 0) {
                    annParenDepth = (annParenDepth + line.count { it == '(' } - line.count { it == ')' }).coerceAtLeast(0)
                    continue
                }
                val fm = funRx.find(line)
                if (fm != null) {
                    val mname = fm.groupValues[1].ifEmpty { fm.groupValues[2] }
                    if (mname.isNotEmpty()) out.getOrPut(activeCls) { mutableSetOf() }.add(mname)
                    pendingTest = false
                    continue
                }
                if (trimmed.isEmpty() || trimmed.startsWith("@")) continue
                if (resetDeclRx.containsMatchIn(line) || trimmed == "}") {
                    pendingTest = false
                }
            }
            return out
        }

        // Negative self-checks for Section 3 / 3b
        val mutableStatusProbe = validateReleaseContractTestEntry(
            mapOf("id" to "T99", "expected_gate" to "REQUIRED_PASS", "status" to "NOT_RUN"),
        )
        if ("MUTABLE_STATUS_FORBIDDEN_IN_CONTRACT:T99" !in mutableStatusProbe) {
            throw GradleException("auditContractsRegistry release-profile mutable-status self-check failed: $mutableStatusProbe")
        }
        val indexerProbeSrc = """
            package kr.ai.os.probe
            data class HelperRow(val id: String)
            class RealProbeSuite {
                // @Test
                // fun commentedGhostTest() {}
                private fun unannotatedHelper() {}
                @Test(dependsOnMethods = ["other"])
                fun `real annotated backtick test`() {}
            }
        """.trimIndent()
        val indexedProbe = extractAnnotatedTestMethods(indexerProbeSrc)
        val probeMethods = indexedProbe["kr.ai.os.probe.RealProbeSuite"] ?: emptySet()
        if ("kr.ai.os.probe.HelperRow" in indexedProbe ||
            "commentedGhostTest" in probeMethods ||
            "unannotatedHelper" in probeMethods ||
            "real annotated backtick test" !in probeMethods
        ) {
            throw GradleException("auditContractsRegistry @Test indexer self-check failed: $indexedProbe")
        }

        val moduleKotlinMethodsCache = mutableMapOf<String, Map<String, Set<String>>>()
        fun indexModuleTestMethods(modDir: String): Map<String, Set<String>> {
            return moduleKotlinMethodsCache.getOrPut(modDir) {
                val out = mutableMapOf<String, MutableSet<String>>()
                val testRoot = File(repoRoot, "$modDir/src/test/kotlin")
                if (testRoot.isDirectory) {
                    testRoot.walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { kf ->
                        for ((fqcn, mset) in extractAnnotatedTestMethods(kf.readText())) {
                            out.getOrPut(fqcn) { mutableSetOf() }.addAll(mset)
                        }
                    }
                }
                out
            }
        }

        val bindingFileRx = Regex("""^T\d{2}\.json$""")
        val boundIds = mutableSetOf<String>()
        var bindingsChecked = 0
        for (mod in parseSettingsModules(repoRoot)) {
            val bDir = File(repoRoot, "$mod/src/test/resources/release-profiles")
            if (!bDir.isDirectory) continue
            val modGradle = ":$mod"
            bDir.listFiles()?.sortedBy { it.name }?.forEach { bf ->
                if (!bf.isFile || bf.extension != "json") return@forEach
                bindingsChecked++
                val rel = bf.relativeTo(repoRoot).path
                if (!bindingFileRx.matches(bf.name)) {
                    hits.add("INVALID_BINDING_FILENAME:$rel")
                    return@forEach
                }
                val bObj = parseJsonObject(bf)
                val tid = bObj["test_id"] as? String ?: ""
                if (tid != bf.nameWithoutExtension || tid !in testOwnerModules) {
                    hits.add("INVALID_BINDING_TEST_ID:$rel:$tid")
                    return@forEach
                }
                if (!boundIds.add(tid)) {
                    hits.add("DUPLICATE_PROFILE_BINDING:$tid:$rel")
                }
                val allowedOwners = testOwnerModules[tid] ?: emptySet()
                if (modGradle !in allowedOwners) {
                    hits.add("BINDING_MODULE_NOT_PROFILE_OWNER:$tid:$modGradle")
                }
                when (val kind = bObj["kind"] as? String ?: "") {
                    "gradle_task" -> {
                        val gTask = bObj["gradle_task"] as? String ?: ""
                        if (gTask.isBlank() || tasks.findByName(gTask) == null) {
                            hits.add("BINDING_UNKNOWN_GRADLE_TASK:$tid:$gTask")
                        }
                    }
                    "junit" -> {
                        @Suppress("UNCHECKED_CAST")
                        val checks = bObj["checks"] as? List<Map<String, Any?>> ?: emptyList()
                        if (checks.isEmpty()) {
                            hits.add("BINDING_EMPTY_CHECKS:$rel")
                        }
                        for (chk in checks) {
                            val targetMod = chk["target_module"] as? String ?: ""
                            val cls = chk["classname"] as? String ?: ""
                            val method = chk["method"] as? String ?: ""
                            if (targetMod !in allowedOwners || !targetMod.startsWith(":")) {
                                hits.add("BINDING_TARGET_NOT_OWNER:$tid:$targetMod")
                                continue
                            }
                            val targetDir = targetMod.removePrefix(":")
                            val methods = indexModuleTestMethods(targetDir)[cls]
                            if (methods == null || method !in methods) {
                                hits.add("BINDING_METHOD_NOT_FOUND:$tid:$targetMod:$cls::$method")
                            }
                        }
                    }
                    else -> hits.add("BINDING_INVALID_KIND:$rel:$kind")
                }
            }
        }

        // 3c. M-01 Runtime Refusal Off-Test Verification: EVERY DISABLED_VERIFIED gate/branch in release_profiles_60.json
        // MUST map to at least one runtime @Test in */src/test/**/*RefusalOffTests.kt asserting Layer0Error + zero DB writes.
        val requiredDisabledVerifiedItems = linkedSetOf<String>()
        @Suppress("UNCHECKED_CAST")
        val disabledGates = (rp["disabled_verified_gates"] as? Map<String, Map<String, Any?>>) ?: emptyMap()
        for ((gateId, gateSpec) in disabledGates) {
            if (gateSpec["status"]?.toString() != "DISABLED_VERIFIED") continue
            @Suppress("UNCHECKED_CAST")
            val branches = (gateSpec["disabled_branches"] as? List<*>)?.map { it.toString() } ?: emptyList()
            if (branches.isEmpty()) {
                requiredDisabledVerifiedItems.add(gateId)
            } else {
                requiredDisabledVerifiedItems.addAll(branches)
            }
        }
        if (requiredDisabledVerifiedItems.isEmpty()) {
            hits.add("RELEASE_PROFILES_EMPTY_DISABLED_VERIFIED_GATES")
        }
        val refusalTestFiles = parseSettingsModules(repoRoot).flatMap { mod ->
            val testDir = File(repoRoot, "$mod/src/test")
            if (!testDir.exists()) emptyList()
            else testDir.walkTopDown().filter { it.isFile && it.name.endsWith("RefusalOffTests.kt") }.toList()
        }
        fun verifyRefusalOffCoverage(items: Set<String>, testSources: List<String>): List<String> {
            val missing = mutableListOf<String>()
            val failClosedRx = Regex("""assertFailsWith\s*<\s*Layer0Error\s*>|catch\s*\(\s*\w+\s*:\s*Layer0Error\s*\)|assertRefusedClosed""")
            val zeroWriteRx = Regex("""assertZeroDbWrites|assertRefusedClosed|assertEquals\([^)]*(?:Count|Rows|0L?)""")
            val refusalCodeAssertionRx = Regex(
                """assertEquals\s*\(\s*(?:(?:[A-Za-z0-9_]+\.)?ERR_DISABLED_VERIFIED[A-Za-z0-9_]*|"(?:ERR_DISABLED_VERIFIED_BRANCH|ERR_HR03_PAYROLL_OUT_OF_PHASE1_SCOPE|ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY|ERR_BT02_[A-Z0-9_]+|ERR_BT05_[A-Z0-9_]+)")\s*,\s*[a-zA-Z0-9_]+\.code\s*\)|assertRefusedClosed""",
            )
            val testBlocks = testSources.flatMap { src ->
                val noComments = src
                    .replace(Regex("""/\*.*?\*/""", setOf(RegexOption.DOT_MATCHES_ALL)), " ")
                    .replace(Regex("""//[^\n]*"""), " ")
                val parts = noComments.split(Regex("""@Test\b"""))
                if (parts.size <= 1) emptyList() else parts.drop(1)
            }
            for (item in items) {
                val matchingBlocks = testBlocks.filter { it.contains("\"$item\"") }
                val covered = matchingBlocks.any { block ->
                    failClosedRx.containsMatchIn(block) &&
                        refusalCodeAssertionRx.containsMatchIn(block) &&
                        zeroWriteRx.containsMatchIn(block)
                }
                if (!covered) {
                    missing.add("DISABLED_VERIFIED_MISSING_RUNTIME_REFUSAL_OFF_TEST:$item")
                }
                // Reject decoy refusal-off tests that tag a DISABLED_VERIFIED branch string while asserting an unrelated error code.
                for (block in matchingBlocks) {
                    if (!refusalCodeAssertionRx.containsMatchIn(block) || !zeroWriteRx.containsMatchIn(block)) {
                        missing.add("DISABLED_VERIFIED_DECOY_REFUSAL_TEST:$item")
                    }
                }
            }
            return missing
        }
        hits.addAll(verifyRefusalOffCoverage(requiredDisabledVerifiedItems, refusalTestFiles.map { it.readText() }))
        val refusalSelfProbe = verifyRefusalOffCoverage(
            setOf("synthetic_untested_disabled_branch"),
            listOf("@Test fun unrelated() { assertEquals(1, 1) }"),
        )
        val refusalDecoySelfProbe = verifyRefusalOffCoverage(
            setOf("multi_entity_rollup_consolidation"),
            listOf(
                """
                @Test fun decoy() {
                    val b = "multi_entity_rollup_consolidation"
                    val err = assertFailsWith<Layer0Error> { op() }
                    assertEquals("ERR_SEAT_ABOLISHED_OR_INACTIVE", err.code)
                    assertZeroDbWrites(b)
                }
                """.trimIndent(),
            ),
        )
        if (refusalSelfProbe.isEmpty() || refusalDecoySelfProbe.none { it.startsWith("DISABLED_VERIFIED_DECOY_REFUSAL_TEST") }) {
            throw GradleException("auditContractsRegistry M-01 refusal-off self-check failed")
        }

        // 4. unwind_manifest.json cross-check against all SQL REFERENCES & tx-ID tables
        val unwind = parseJsonObject(File(contractsDir, "unwind_manifest.json"))
        @Suppress("UNCHECKED_CAST")
        val unwindEntries = unwind["tables"] as List<Map<String, Any?>>
        val unwindByTable = mutableMapOf<String, Map<String, Any?>>()
        for (e in unwindEntries) {
            val tbl = (e["table"] as String).lowercase()
            val owner = e["owner_module"] as? String ?: ""
            val mech = e["reversal_mechanism"] as? String ?: ""
            if (owner !in allRegisteredGradlePaths) hits.add("UNWIND_UNKNOWN_OWNER:$tbl:$owner")
            if (mech.isBlank()) hits.add("UNWIND_MISSING_MECHANISM:$tbl")
            unwindByTable[tbl] = e
        }

        fun findMissingUnwindTables(sqlText: String, registeredTables: Map<String, Map<String, Any?>>): List<String> {
            val missing = mutableListOf<String>()
            val txColRx = Regex("""\b(?:event_id|act_id|approval_act_id|leg_id|lot_id|alloc_id|proposal_id|outbox_id|batch_id|transaction_id|is_reversal)\b""")
            val refRx = Regex("""\bREFERENCES\s+([a-zA-Z0-9_.]+)""", RegexOption.IGNORE_CASE)
            for ((rawTbl, body) in extractCreateTableBlocks(sqlText)) {
                var tbl = rawTbl.lowercase()
                if (tbl.endsWith("_")) continue
                if (!tbl.contains(".")) tbl = "public.$tbl"
                val cleanBody = maskSqlCommentsAndStrings(body)
                val sqlRefs = refRx.findAll(cleanBody).map { m ->
                    val r = m.groupValues[1].lowercase()
                    if ('.' in r) r else "public.$r"
                }.toSet()
                val entry = registeredTables[tbl]
                if ((sqlRefs.isNotEmpty() || txColRx.containsMatchIn(cleanBody)) && entry == null) {
                    missing.add(tbl)
                } else if (entry != null && sqlRefs.isNotEmpty()) {
                    @Suppress("UNCHECKED_CAST")
                    val manifestRefs = ((entry["references"] as? List<*>) ?: emptyList<Any>()).map { it.toString().lowercase() }.toSet()
                    if (manifestRefs != sqlRefs) {
                        missing.add("$tbl(refs:$manifestRefs!=sql:$sqlRefs)")
                    }
                }
            }
            return missing
        }

        var sqlChecked = 0
        for (mod in parseSettingsModules(repoRoot)) {
            val sqlDir = File(repoRoot, "$mod/src/main/resources/sql")
            if (!sqlDir.exists()) continue
            sqlDir.walkTopDown().filter { it.isFile && it.extension == "sql" }.forEach { f ->
                sqlChecked++
                for (missingTbl in findMissingUnwindTables(f.readText(), unwindByTable)) {
                    hits.add("SQL_TX_OR_FK_TABLE_MISSING_FROM_UNWIND_MANIFEST:${f.name}:$missingTbl")
                }
            }
        }
        val selfUnwindProbe = findMissingUnwindTables(
            "CREATE TABLE l1_acct.unregistered_tx (id UUID PRIMARY KEY, event_id UUID REFERENCES public.event(event_id));",
            unwindByTable,
        )
        if (selfUnwindProbe != listOf("l1_acct.unregistered_tx")) {
            throw GradleException("auditContractsRegistry unwind self-check failed: $selfUnwindProbe")
        }

        // 5. sealed_evals_manifest.sha256 & zero sealed eval leaks inside OS repo
        val sealedManifest = File(contractsDir, "sealed_evals_manifest.sha256").readText()
        if (!sealedManifest.contains("jaemunpark-source/OS-sealed-evals")) {
            hits.add("SEALED_MANIFEST_MISSING_PRIVATE_REPO_POINTER")
        }
        val leakedSealedFiles = repoRoot.walkTopDown()
            .onEnter { d -> d.name !in ignoredBuildDirs && d.name != "specs" }
            .filter { f ->
                f.isFile && f.name != "sealed_evals_manifest.sha256" &&
                    Regex("""(sealed_eval|blind_key|answer_key|planted_bug)""", RegexOption.IGNORE_CASE).containsMatchIn(f.name)
            }
            .map { it.relativeTo(repoRoot).path }
            .toList()
        if (leakedSealedFiles.isNotEmpty()) {
            hits.add("SEALED_MATERIAL_LEAKED_IN_OS:$leakedSealedFiles")
        }

        println("CONTRACTS_SQL_CHECKED=$sqlChecked UNWIND_TABLES=${unwindByTable.size} RELEASE_TESTS=${seenIds.size} RELEASE_BINDINGS=$bindingsChecked VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) throw GradleException("Contract/registry verification failures: $hits")
    }
}

tasks.register("emitReleaseProfileReport") {
    group = "verification"
    description = "Compiles live 60-test capability readiness from per-test bindings and JUnit XML results into build/reports/release_profile_status.json"
    mustRunAfter(
        "auditLicenses",
        "auditNoPythonInProductModules",
        "auditCorePurity",
        "auditRepoHygiene",
        "auditSingleWriterLedger",
        "auditGateIntegrity",
        "auditNoSilentCatches",
        "auditNoFloatMoney",
        "auditSqlGovernanceAndGrants",
        "auditModelResidencyAndTelemetry",
        "auditInstructionHygieneAndStaleRefs",
        "auditCiOidcOnly",
        "auditContractsRegistry",
    )
    subprojects.forEach { sp ->
        mustRunAfter(sp.tasks.matching { it.name == "test" || it.name == "check" })
    }
    outputs.upToDateWhen { false }
    doLast {
        val rp = parseJsonObject(File(repoRoot, "contracts/release_profiles_60.json"))
        val settingsMods = parseSettingsModules(repoRoot)

        // 1. Load per-test bindings
        val bindingsById = mutableMapOf<String, Map<String, Any?>>()
        for (mod in settingsMods) {
            val bDir = File(repoRoot, "$mod/src/test/resources/release-profiles")
            if (!bDir.isDirectory) continue
            bDir.listFiles()?.filter { it.isFile && it.extension == "json" }?.forEach { bf ->
                val obj = parseJsonObject(bf)
                val tid = obj["test_id"] as? String
                if (!tid.isNullOrBlank()) {
                    bindingsById[tid] = obj
                }
            }
        }

        // 2. Parse JUnit XML results ONLY for modules whose `:test` task executed in THIS Gradle build (blocks stale-XML false PASS)
        val executedTestModules = settingsMods
            .filter { mod -> project.findProject(":$mod")?.tasks?.findByName("test")?.state?.executed == true }
            .map { ":$it" }
            .toSet()

        val dbf = DocumentBuilderFactory.newInstance().apply {
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            setFeature("http://xml.org/sax/features/external-general-entities", false)
            setFeature("http://xml.org/sax/features/external-parameter-entities", false)
            isXIncludeAware = false
            isExpandEntityReferences = false
        }
        val xmlResults = mutableMapOf<Triple<String, String, String>, String>()
        for (mod in settingsMods) {
            val modGradle = ":$mod"
            if (modGradle !in executedTestModules) continue
            val resDir = File(repoRoot, "$mod/build/test-results/test")
            if (!resDir.isDirectory) continue
            resDir.listFiles { f -> f.isFile && f.name.startsWith("TEST-") && f.extension == "xml" }?.forEach { xf ->
                val doc = dbf.newDocumentBuilder().parse(xf)
                val cases = doc.getElementsByTagName("testcase")
                for (i in 0 until cases.length) {
                    val el = cases.item(i) as? Element ?: continue
                    val cls = el.getAttribute("classname").trim()
                    val rawName = el.getAttribute("name").trim()
                    val cleanName = rawName.removeSuffix("()")
                    val hasFailure = el.getElementsByTagName("failure").length > 0 ||
                        el.getElementsByTagName("error").length > 0 ||
                        el.getElementsByTagName("skipped").length > 0
                    val status = if (hasFailure) "FAIL" else "PASS"
                    val keyRaw = Triple(modGradle, cls, rawName)
                    val keyClean = Triple(modGradle, cls, cleanName)
                    if (xmlResults[keyRaw] != "FAIL") xmlResults[keyRaw] = status
                    if (xmlResults[keyClean] != "FAIL") xmlResults[keyClean] = status
                }
            }
        }

        // 3. Evaluate all 60 profile tests fail-closed
        val counts = linkedMapOf(
            "PASS" to 0,
            "DISABLED_VERIFIED_PASS" to 0,
            "FAIL" to 0,
            "NOT_RUN_IN_BUILD" to 0,
            "UNWIRED" to 0,
        )
        var totalTests = 0
        val outProfiles = mutableListOf<Map<String, Any?>>()
        val failedIds = mutableListOf<String>()

        @Suppress("UNCHECKED_CAST")
        val profiles = rp["profiles"] as List<Map<String, Any?>>
        for (p in profiles) {
            val outTests = mutableListOf<Map<String, Any?>>()
            @Suppress("UNCHECKED_CAST")
            val tests = p["tests"] as List<Map<String, Any?>>
            for (t in tests) {
                totalTests++
                val tid = t["id"] as String
                val tname = t["name"] as String
                val expectedGate = (t["expected_gate"] as? String) ?: "REQUIRED_PASS"
                val binding = bindingsById[tid]

                val (liveStatus, bindingSummary) = if (binding == null) {
                    "UNWIRED" to null
                } else {
                    when (binding["kind"] as? String) {
                        "gradle_task" -> {
                            val gTaskName = binding["gradle_task"] as String
                            val gTask = tasks.findByName(gTaskName)
                            val st = when {
                                gTask == null -> "FAIL"
                                !gTask.state.executed -> "NOT_RUN_IN_BUILD"
                                gTask.state.failure != null -> "FAIL"
                                expectedGate == "DISABLED_VERIFIED" -> "DISABLED_VERIFIED_PASS"
                                else -> "PASS"
                            }
                            st to "gradle:$gTaskName"
                        }
                        "junit" -> {
                            @Suppress("UNCHECKED_CAST")
                            val checks = binding["checks"] as List<Map<String, Any?>>
                            val outcomes = checks.map { c ->
                                val key = Triple(
                                    c["target_module"] as String,
                                    c["classname"] as String,
                                    c["method"] as String,
                                )
                                xmlResults[key]
                            }
                            val st = when {
                                outcomes.any { it == "FAIL" } -> "FAIL"
                                outcomes.any { it == null } -> "NOT_RUN_IN_BUILD"
                                expectedGate == "DISABLED_VERIFIED" -> "DISABLED_VERIFIED_PASS"
                                else -> "PASS"
                            }
                            val summary = if (checks.size == 1) {
                                val c0 = checks.first()
                                "${(c0["classname"] as String).substringAfterLast('.')}::${c0["method"]}"
                            } else {
                                "${checks.size} checks (${(checks.first()["classname"] as String).substringAfterLast('.')}+)"
                            }
                            st to summary
                        }
                        else -> "FAIL" to "invalid-binding"
                    }
                }

                counts[liveStatus] = (counts[liveStatus] ?: 0) + 1
                if (liveStatus == "FAIL") failedIds.add(tid)
                outTests.add(
                    linkedMapOf(
                        "id" to tid,
                        "name" to tname,
                        "expected_gate" to expectedGate,
                        "status" to liveStatus,
                        "binding" to bindingSummary,
                    ),
                )
            }
            outProfiles.add(
                linkedMapOf(
                    "profile_id" to p["profile_id"],
                    "title" to p["title"],
                    "owner_modules" to p["owner_modules"],
                    "release_stage_gate" to p["release_stage_gate"],
                    "tests" to outTests,
                ),
            )
        }

        val gitSha = try {
            val proc = ProcessBuilder("git", "rev-parse", "--short=10", "HEAD")
                .directory(repoRoot)
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader().readText().trim()
            if (proc.waitFor() == 0 && out.isNotEmpty()) out else "unknown"
        } catch (ex: Exception) {
            logger.warn("Unable to read git HEAD for release_profile_status.json: ${ex.message}")
            "unknown"
        }

        val report = linkedMapOf(
            "schema_version" to "ReleaseProfileStatusReportV1",
            "generated_at_utc" to Instant.now().toString(),
            "git_sha" to gitSha,
            "total_tests" to totalTests,
            "counts" to counts,
            "profiles" to outProfiles,
        )

        val outFile = File(repoRoot, "build/reports/release_profile_status.json")
        outFile.parentFile.mkdirs()
        outFile.writeText(JsonOutput.prettyPrint(JsonOutput.toJson(report)) + "\n")
        println(
            "RELEASE_PROFILE_REPORT_WRITTEN=${outFile.relativeTo(repoRoot).path} " +
                "PASS=${counts["PASS"]} DISABLED_VERIFIED_PASS=${counts["DISABLED_VERIFIED_PASS"]} " +
                "FAIL=${counts["FAIL"]} NOT_RUN_IN_BUILD=${counts["NOT_RUN_IN_BUILD"]} UNWIRED=${counts["UNWIRED"]}",
        )
        if (failedIds.isNotEmpty()) {
            throw GradleException("Bound 60-profile tests failed: $failedIds")
        }
    }
}
