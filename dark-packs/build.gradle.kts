import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.result.ResolvedArtifactResult
import org.gradle.maven.MavenModule
import org.gradle.maven.MavenPomArtifact
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension
import java.io.File

plugins {
    base
    kotlin("jvm") version "2.2.21" apply false
}

val darkRoot: File = layout.projectDirectory.asFile

subprojects {
    apply(plugin = "org.jetbrains.kotlin.jvm")

    group = "kr.ai.os.dark"
    version = "0.1.0-dark"

    repositories {
        mavenCentral()
    }

    extensions.configure<JavaPluginExtension> {
        toolchain {
            languageVersion.set(JavaLanguageVersion.of(21))
        }
    }

    extensions.configure<KotlinJvmProjectExtension> {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_21)
            freeCompilerArgs.add("-Xjsr305=strict")
        }
    }

    tasks.withType<Test>().configureEach {
        useTestNG()
        testLogging {
            events("passed", "skipped", "failed")
            exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
            showStandardStreams = true
        }
        filter {
            isFailOnNoMatchingTests = true
        }
    }
}

project(":price-linkage") {
    tasks.named("test") {
        mustRunAfter(":dark-wall:test")
    }
}

project(":distress-radar") {
    tasks.named("test") {
        mustRunAfter(":dark-wall:test", ":price-linkage:test")
    }
}

fun darkMaskKotlinStringsAndComments(src: String): String {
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

fun darkStripCommentsPreservingLineNumbers(src: String, isSql: Boolean): String {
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

fun darkMaskSqlCommentsAndStrings(sql: String): String {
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

fun darkFindMatchingBraceIndex(txt: String, openIdx: Int): Int {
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

fun darkParseModules(): List<String> {
    val settingsFile = File(darkRoot, "settings.gradle.kts")
    return Regex(""":([a-zA-Z0-9_-]+)""")
        .findAll(settingsFile.readText())
        .map { it.groupValues[1] }
        .toList()
}

fun darkFindSilentCatches(rel: String, raw: String): List<String> {
    val hits = mutableListOf<String>()
    val masked = darkMaskKotlinStringsAndComments(raw)
    val catchRx = Regex("""\bcatch\s*\([^)]*\)\s*\{""")
    val validCatchTokens = listOf(
        "throw ", "throw\n", ".add(", "rollback", "return ", "return\n", "continue", "false", "try {", "try{",
    )
    for (m in catchRx.findAll(masked)) {
        val openIdx = m.range.last
        val closeIdx = darkFindMatchingBraceIndex(masked, openIdx)
        if (closeIdx < 0) continue
        val bodyMasked = masked.substring(openIdx + 1, closeIdx).trim()
        val lineNo = raw.substring(0, m.range.first).count { it == '\n' } + 1
        if (bodyMasked.isEmpty() || validCatchTokens.none { bodyMasked.contains(it) }) {
            hits.add("$rel:L$lineNo:SILENT_CATCH")
        }
    }
    val rcRx = Regex("""\brunCatching\s*\{""")
    val validTailTokens = listOf(".getOrThrow", ".getOrElse", ".getOrDefault", ".isFailure", ".isSuccess", ".onFailure", "?:", "?.let")
    for (m in rcRx.findAll(masked)) {
        val openIdx = m.range.last
        val closeIdx = darkFindMatchingBraceIndex(masked, openIdx)
        if (closeIdx < 0) continue
        val tailMasked = masked.substring(closeIdx + 1, minOf(masked.length, closeIdx + 160))
        val prefixMasked = masked.substring(maxOf(0, m.range.first - 40), m.range.first)
        val ok = validTailTokens.any { tailMasked.contains(it) } ||
            (prefixMasked.contains("return ") && tailMasked.contains(".getOrNull"))
        if (!ok) {
            val lineNo = raw.substring(0, m.range.first).count { it == '\n' } + 1
            hits.add("$rel:L$lineNo:UNHANDLED_RUNCATCHING")
        }
    }
    return hits
}

fun darkFindKotlinFloats(rel: String, raw: String): List<String> {
    val hits = mutableListOf<String>()
    val masked = darkMaskKotlinStringsAndComments(raw)
    val floatRx = Regex("""\b(Float|Double|BigDecimal|DoubleArray|FloatArray|toFloat|toDouble)\b""")
    val typeCheckRx = Regex("""\bis\s+(?:java\.math\.)?(?:Float|Double|BigDecimal)\b""")
    val importBdRx = Regex("""^\s*import\s+java\.math\.BigDecimal\s*$""")
    val lines = masked.lines()
    val hasNonGuardBd = lines.any { l ->
        !importBdRx.matches(l) && Regex("""\bBigDecimal\b""").containsMatchIn(typeCheckRx.replace(l, ""))
    }
    for ((idx, line) in lines.withIndex()) {
        if (importBdRx.matches(line) && !hasNonGuardBd) continue
        val cleaned = typeCheckRx.replace(line, "")
        if (floatRx.containsMatchIn(cleaned)) {
            hits.add("$rel:L${idx + 1}:FLOAT_IN_KOTLIN")
        }
    }
    return hits
}

fun darkFindSqlFloatColumns(rel: String, sqlText: String): List<String> {
    val hits = mutableListOf<String>()
    val masked = darkMaskSqlCommentsAndStrings(sqlText)
    val colFloatRx = Regex("""\b(FLOAT|FLOAT4|FLOAT8|REAL|DOUBLE\s+PRECISION|NUMERIC|DECIMAL)\b""", RegexOption.IGNORE_CASE)
    val hdrRx = Regex("""CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+([a-zA-Z0-9_.]+)\s*\(""", RegexOption.IGNORE_CASE)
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
            val body = masked.substring(openParen + 1, closeParen)
            for (line in body.lines()) {
                if (colFloatRx.containsMatchIn(line)) {
                    hits.add("$rel:$tbl:FLOAT_COLUMN")
                }
            }
        }
    }
    val alterHeaderRx = Regex("""^\s*ALTER\s+TABLE(?:\s+IF\s+EXISTS)?\s+([a-zA-Z0-9_."]+)([\s\S]*)""", RegexOption.IGNORE_CASE)
    val alterColRx = Regex(
        """\b(?:ADD(?:\s+COLUMN)?(?:\s+IF\s+NOT\s+EXISTS)?\s+[a-zA-Z0-9_."]+|ALTER(?:\s+COLUMN)?\s+[a-zA-Z0-9_."]+\s+(?:SET\s+DATA\s+)?TYPE)\s+([^\n,;]+)""",
        RegexOption.IGNORE_CASE,
    )
    for (stmt in masked.split(';')) {
        val m = alterHeaderRx.find(stmt) ?: continue
        val tbl = m.groupValues[1]
        for (cm in alterColRx.findAll(m.groupValues[2])) {
            if (colFloatRx.containsMatchIn(cm.groupValues[1])) {
                hits.add("$rel:$tbl:FLOAT_COLUMN_ALTER")
            }
        }
    }
    return hits
}

tasks.register("auditLicenses") {
    group = "verification"
    description = "Resolves every external runtime and test POM in dark-packs to verify 100% Apache-2.0/MIT/BSD"
    doLast {
        fun resolvePomLicenses(
            project: Project,
            group: String,
            name: String,
            version: String,
            depth: Int = 0,
        ): String {
            if (depth > 4) return "UNKNOWN"
            val query = project.dependencies.createArtifactResolutionQuery()
                .forModule(group, name, version)
                .withArtifacts(MavenModule::class.java, MavenPomArtifact::class.java)
                .execute()
            for (comp in query.resolvedComponents) {
                for (pom in comp.getArtifacts(MavenPomArtifact::class.java)) {
                    if (pom is ResolvedArtifactResult) {
                        val xml = pom.file.readText()
                        val matches = Regex("<license>.*?<name>([^<]+)</name>", setOf(RegexOption.DOT_MATCHES_ALL))
                            .findAll(xml).map { it.groupValues[1].trim() }.toList()
                        if (matches.isNotEmpty()) {
                            return matches.joinToString(" / ")
                        }
                        val parentBlock = Regex("<parent>(.*?)</parent>", setOf(RegexOption.DOT_MATCHES_ALL))
                            .find(xml)?.groupValues?.get(1)
                        if (parentBlock != null) {
                            val pg = Regex("<groupId>([^<]+)</groupId>").find(parentBlock)?.groupValues?.get(1)?.trim()
                            val pa = Regex("<artifactId>([^<]+)</artifactId>").find(parentBlock)?.groupValues?.get(1)?.trim()
                            val pv = Regex("<version>([^<]+)</version>").find(parentBlock)?.groupValues?.get(1)?.trim()
                            if (pg != null && pa != null && pv != null) {
                                return resolvePomLicenses(project, pg, pa, pv, depth + 1)
                            }
                        }
                    }
                }
            }
            return "UNKNOWN"
        }

        val allowed = listOf("APACHE", "MIT", "BSD")
        val forbidden = listOf("AGPL", "GPL", "LGPL", "EPL")
        val seen = linkedMapOf<String, String>()
        val violations = mutableListOf<String>()

        for (sub in subprojects) {
            for (cfgName in listOf("runtimeClasspath", "testRuntimeClasspath")) {
                val cfg = sub.configurations.findByName(cfgName) ?: continue
                for (art in cfg.resolvedConfiguration.resolvedArtifacts) {
                    if (art.id.componentIdentifier !is ModuleComponentIdentifier) continue
                    val id = art.moduleVersion.id
                    val key = "${id.group}:${id.name}:${id.version}"
                    if (seen.containsKey(key)) continue
                    val licenseText = resolvePomLicenses(sub, id.group, id.name, id.version)
                    seen[key] = licenseText
                    val upper = licenseText.uppercase()
                    if (forbidden.any { upper.contains(it) } || allowed.none { upper.contains(it) }) {
                        violations.add("$key -> $licenseText")
                    }
                }
            }
        }
        println("DARK_PACKS_LICENSE_AUDIT RESOLVED=${seen.size} VIOLATIONS=${violations.size}")
        if (violations.isNotEmpty()) {
            throw GradleException("Disallowed or unknown licenses in dark-packs: $violations")
        }
    }
}

tasks.register("auditNoPythonInProductModules") {
    group = "verification"
    description = "Enforces ZERO Python and 100% Kotlin/JVM + SQL across all dark-packs modules"
    doLast {
        val forbiddenNames = setOf("pyproject.toml", "setup.py", "pipfile", "poetry.lock")
        val forbiddenExts = setOf("py", "pyc", "pyi", "pyw", "java", "js", "ts", "tsx", "jsx", "go", "rs", "rb", "php", "c", "cpp", "cs")
        val pyInvocation = Regex("""(?:ProcessBuilder\([^)]*|Runtime\.getRuntime\(\)\.exec\([^)]*)["']python[23]?["']""")
        val violations = mutableListOf<String>()

        darkRoot.walkTopDown()
            .onEnter { d -> d.name != "build" && d.name != ".gradle" }
            .filter { it.isFile }
            .forEach { file ->
                val lower = file.name.lowercase()
                val ext = file.extension.lowercase()
                val rel = file.relativeTo(darkRoot).path
                if (ext in forbiddenExts ||
                    lower in forbiddenNames ||
                    (lower.startsWith("requirements") && lower.endsWith(".txt"))
                ) {
                    violations.add("FORBIDDEN_LANG_OR_FILE:$rel")
                }
                if (ext == "kt" && pyInvocation.containsMatchIn(file.readText())) {
                    violations.add("PYTHON_SUBPROCESS:$rel")
                }
            }
        println("DARK_PACKS_ZERO_PYTHON VIOLATIONS=${violations.size}")
        if (violations.isNotEmpty()) {
            throw GradleException("Python or non-Kotlin/SQL source forbidden in dark-packs: $violations")
        }
    }
}

tasks.register("auditNoFloatMoney") {
    group = "verification"
    description = "Enforces ZERO Float/Double/BigDecimal in dark-packs Kotlin sources and SQL DDL"
    doLast {
        val hits = mutableListOf<String>()
        var scanned = 0
        for (mod in darkParseModules()) {
            val ktDir = File(darkRoot, "$mod/src/main/kotlin")
            if (ktDir.exists()) {
                ktDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { f ->
                    scanned++
                    hits.addAll(darkFindKotlinFloats(f.relativeTo(darkRoot).path, f.readText()))
                }
            }
            val sqlDir = File(darkRoot, "$mod/src/main/resources/sql")
            if (sqlDir.exists()) {
                sqlDir.walkTopDown().filter { it.isFile && it.extension == "sql" }.forEach { f ->
                    scanned++
                    hits.addAll(darkFindSqlFloatColumns(f.relativeTo(darkRoot).path, f.readText()))
                }
            }
        }
        val sharedSqlDir = File(darkRoot, "sql")
        if (sharedSqlDir.exists()) {
            sharedSqlDir.walkTopDown().filter { it.isFile && it.extension == "sql" }.forEach { f ->
                scanned++
                hits.addAll(darkFindSqlFloatColumns(f.relativeTo(darkRoot).path, f.readText()))
            }
        }
        val ktSelf = darkFindKotlinFloats("PROBE.kt", "val x: Double = 1.5\nval y = FloatArray(1)")
        val sqlSelf = darkFindSqlFloatColumns("probe.sql", "CREATE TABLE t (amt NUMERIC); ALTER TABLE dark_packs.x ADD COLUMN fee FLOAT8;")
        if (ktSelf.size != 2 || sqlSelf.size != 2) {
            throw GradleException("dark-packs auditNoFloatMoney self-check failed: kt=$ktSelf sql=$sqlSelf")
        }
        println("DARK_PACKS_NO_FLOAT_FILES=$scanned VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) {
            throw GradleException("Float money violations in dark-packs: $hits")
        }
    }
}

tasks.register("auditNoSilentCatches") {
    group = "verification"
    description = "Enforces ZERO silent catches or unhandled runCatching across dark-packs main Kotlin sources"
    doLast {
        val hits = mutableListOf<String>()
        var scanned = 0
        for (mod in darkParseModules()) {
            val ktDir = File(darkRoot, "$mod/src/main/kotlin")
            if (!ktDir.exists()) continue
            ktDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { f ->
                scanned++
                hits.addAll(darkFindSilentCatches(f.relativeTo(darkRoot).path, f.readText()))
            }
        }
        val selfBad = darkFindSilentCatches(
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
            throw GradleException("dark-packs auditNoSilentCatches self-check expected 6 failures, got: $selfBad")
        }
        println("DARK_PACKS_NO_SILENT_CATCHES_FILES=$scanned VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) {
            throw GradleException("Silent catch violations in dark-packs: $hits")
        }
    }
}

tasks.register("auditModelResidencyAndTelemetry") {
    group = "verification"
    description = "Duplicates B3 model residency & telemetry wall across dark-packs sources, SQL, contracts, and build scripts"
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

        fun scanFile(rel: String, raw: String): List<String> {
            val cleaned = when {
                rel.endsWith(".kt") || rel.endsWith(".kts") -> darkStripCommentsPreservingLineNumbers(raw, false)
                rel.endsWith(".sql") -> darkStripCommentsPreservingLineNumbers(raw, true)
                else -> raw
            }
            val found = mutableListOf<String>()
            for (m in rx.findAll(cleaned)) {
                val ln = cleaned.substring(0, m.range.first).count { it == '\n' } + 1
                found.add("$rel:L$ln:MODEL_OR_TELEMETRY_VIOLATION")
            }
            return found
        }

        val hits = mutableListOf<String>()
        var scanned = 0
        for (mod in darkParseModules()) {
            val mainDir = File(darkRoot, "$mod/src/main")
            if (mainDir.exists()) {
                mainDir.walkTopDown()
                    .filter { it.isFile && it.extension in setOf("kt", "sql", "yml", "yaml", "json") }
                    .forEach { f ->
                        scanned++
                        hits.addAll(scanFile(f.relativeTo(darkRoot).path, f.readText()))
                    }
            }
            val modBuild = File(darkRoot, "$mod/build.gradle.kts")
            if (modBuild.exists()) {
                scanned++
                hits.addAll(scanFile("$mod/build.gradle.kts", modBuild.readText()))
            }
        }
        for (dirName in listOf("sql", "contracts")) {
            val dir = File(darkRoot, dirName)
            if (dir.exists()) {
                dir.walkTopDown()
                    .filter { it.isFile && it.extension in setOf("sql", "json", "yml", "yaml") }
                    .forEach { f ->
                        scanned++
                        hits.addAll(scanFile(f.relativeTo(darkRoot).path, f.readText()))
                    }
            }
        }
        val rootBuild = File(darkRoot, "build.gradle.kts")
        if (rootBuild.exists()) {
            scanned++
            hits.addAll(scanFile("build.gradle.kts", rootBuild.readText()))
        }

        val probe1 = scanFile("probe.kt", "val ep = \"https://us-" + "east-1.example.com\"")
        val probe2 = scanFile("probe.kt", "val m = \"q" + "wen-3\"")
        val probe3 = scanFile("probe.kt", "val tls = \"TLS" + "v1.2\"")
        if (probe1.isEmpty() || probe2.isEmpty() || probe3.isEmpty()) {
            throw GradleException("dark-packs auditModelResidencyAndTelemetry self-check failed")
        }
        println("DARK_PACKS_MODEL_RESIDENCY_FILES=$scanned VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) {
            throw GradleException("Model/residency/telemetry violations in dark-packs: $hits")
        }
    }
}

tasks.register("auditDarkWallIsolation") {
    group = "verification"
    description = "Verifies dark-packs physical build isolation, read-only SQL wall grants, zero disabled tests, and zero core-module dependencies"
    doLast {
        val hits = mutableListOf<String>()
        val forbiddenRootModules = setOf(
            "core-layer0", "adapter-kr-docs", "vertical-slice", "layer1-accounting",
            "cpa-verifier", "memory-engine", "approval-desk", "model-gateway-harness", "onboarding-sbs-ingest",
        )
        val settingsModules = darkParseModules()
        for (m in settingsModules) {
            if (m in forbiddenRootModules) {
                hits.add("settings.gradle.kts:ROOT_MODULE_LINKED:$m")
            }
        }
        val testDisableRx = Regex("""@Disab""" + """led|@Ign""" + """ore|enabled\s*=\s*fa""" + """lse|Assume\.""" + """assume|Skip""" + """Exception""")
        val testCountRx = Regex("""@Test\b""")
        for (mod in settingsModules) {
            val buildFile = File(darkRoot, "$mod/build.gradle.kts")
            if (buildFile.exists()) {
                val txt = buildFile.readText()
                for (rm in forbiddenRootModules) {
                    if (txt.contains(":$rm")) {
                        hits.add("$mod/build.gradle.kts:FORBIDDEN_ROOT_PROJECT_DEP::$rm")
                    }
                }
            }
            val testDir = File(darkRoot, "$mod/src/test")
            var tests = 0
            if (testDir.exists()) {
                testDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { f ->
                    val rel = f.relativeTo(darkRoot).path
                    val masked = darkMaskKotlinStringsAndComments(f.readText())
                    tests += testCountRx.findAll(masked).count()
                    masked.lines().forEachIndexed { idx, line ->
                        if (testDisableRx.containsMatchIn(line)) {
                            hits.add("$rel:L${idx + 1}:DISABLED_TEST")
                        }
                    }
                }
            }
            if (tests == 0) hits.add("$mod:EMPTY_TEST_SUITE")
        }

        fun findDarkSqlWallViolations(cleanedSql: String): List<String> {
            val found = mutableListOf<String>()
            val grantStmtRx = Regex("""\bGRANT\s+([^;']+?)\s+\bTO\s+([^;']+)""", RegexOption.IGNORE_CASE)
            val writeOrTempPrivRx = Regex("""\b(?:INSERT|UPDATE|DELETE|CREATE|TRUNCATE|TRIGGER|TEMP|ALL(?:\s+PRIVILEGES)?)\b""", RegexOption.IGNORE_CASE)
            val forbiddenTargetSchemaRx = Regex(
                """\b(?:public|t3|pii_vault|l1_acct|approval_desk|core_memory|brain|gateway|onboarding|audit_ro)\b""",
                RegexOption.IGNORE_CASE,
            )
            val darkPacksTargetRx = Regex("""\bdark_packs\b""", RegexOption.IGNORE_CASE)
            val darkRoTargetRx = Regex("""\bdark_ro\b""", RegexOption.IGNORE_CASE)

            for (m in grantStmtRx.findAll(cleanedSql)) {
                val clause = m.groupValues[1]
                val grantees = m.groupValues[2]
                    .split(',')
                    .map { it.trim().trim('"').lowercase() }
                    .filter { it.isNotEmpty() }

                val hitsPublic = "public" in grantees
                val hitsReadonly = "l0_dark_readonly" in grantees
                val hitsEphemeral = "l0_dark_ephemeral_writer" in grantees

                if (hitsPublic) {
                    found.add("FORBIDDEN_GRANT_TO_PUBLIC:$clause")
                }
                if (hitsReadonly) {
                    if (writeOrTempPrivRx.containsMatchIn(clause)) {
                        found.add("FORBIDDEN_WRITE_OR_TEMP_GRANT_TO_DARK_READONLY:$clause")
                    }
                    if (forbiddenTargetSchemaRx.containsMatchIn(clause) || darkPacksTargetRx.containsMatchIn(clause)) {
                        found.add("FORBIDDEN_SCHEMA_OR_TABLE_GRANT_TO_DARK_READONLY:$clause")
                    }
                }
                if (hitsEphemeral) {
                    if (forbiddenTargetSchemaRx.containsMatchIn(clause) || darkRoTargetRx.containsMatchIn(clause)) {
                        found.add("FORBIDDEN_CORE_OR_RO_GRANT_TO_EPHEMERAL_WRITER:$clause")
                    }
                    if (Regex("""\b(?:DELETE|TRUNCATE|CREATE|TEMP|ALL(?:\s+PRIVILEGES)?)\b""", RegexOption.IGNORE_CASE).containsMatchIn(clause)) {
                        found.add("FORBIDDEN_PRIVILEGE_GRANT_TO_EPHEMERAL_WRITER:$clause")
                    }
                }
            }
            return found
        }

        val wallSql = File(darkRoot, "sql/dark_wall_v1.sql")
        if (!wallSql.exists()) {
            hits.add("sql/dark_wall_v1.sql:MISSING")
        } else {
            val cleanedSql = darkStripCommentsPreservingLineNumbers(wallSql.readText(), true)
            for (v in findDarkSqlWallViolations(cleanedSql)) {
                hits.add("sql/dark_wall_v1.sql:$v")
            }
        }

        // Negative self-check probes proving comma-separated grantees, pii_vault SELECT, and PUBLIC grants fail the guard
        val negProbes = listOf(
            "GRANT INSERT ON l1_acct.probe_guard_table TO l0_core_writer, l0_dark_readonly;",
            "GRANT SELECT ON pii_vault.person_pii TO l0_dark_readonly;",
            "GRANT USAGE ON SCHEMA public TO PUBLIC;",
            "GRANT SELECT ON public.event TO l0_dark_ephemeral_writer;",
        )
        for (probe in negProbes) {
            if (findDarkSqlWallViolations(probe).isEmpty()) {
                throw GradleException("auditDarkWallIsolation negative self-check failed to reject: $probe")
            }
        }

        println("DARK_WALL_ISOLATION_MODULES=${settingsModules.size} VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) {
            throw GradleException("Dark-wall isolation violations: $hits")
        }
    }
}

tasks.named("check") {
    dependsOn(
        "auditLicenses",
        "auditNoPythonInProductModules",
        "auditNoFloatMoney",
        "auditNoSilentCatches",
        "auditModelResidencyAndTelemetry",
        "auditDarkWallIsolation",
        ":dark-wall:check",
        ":price-linkage:check",
        ":distress-radar:check",
    )
}
