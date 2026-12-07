import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension

plugins {
    base
    kotlin("jvm") version "2.2.21" apply false
}

subprojects {
    apply(plugin = "org.jetbrains.kotlin.jvm")

    group = "kr.ai.os"
    version = "0.1.0"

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

project(":vertical-slice") {
    tasks.named("test") {
        mustRunAfter(":core-layer0:test", ":adapter-kr-docs:test")
    }
}

tasks.register("auditLicenses") {
    group = "verification"
    description = "Resolves every external runtime and test POM across all subprojects to verify 100% Apache-2.0/MIT/BSD"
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
        println("LICENSE_AUDIT RESOLVED=${seen.size} VIOLATIONS=${violations.size}")
        if (violations.isNotEmpty()) {
            throw GradleException("Disallowed or unknown licenses detected: $violations")
        }
    }
}

tasks.register("auditNoPythonInProductModules") {
    group = "verification"
    description = "Enforces ZERO Python and 100% Kotlin/JVM + SQL across all product code modules"
    doLast {
        val productDirs = listOf(
            "core-layer0",
            "adapter-kr-docs",
            "vertical-slice",
            "layer1-accounting",
            "cpa-verifier",
            "memory-engine",
            "approval-desk",
            "model-gateway-harness",
            "onboarding-sbs-ingest",
        )
        val forbiddenNames = setOf("pyproject.toml", "setup.py", "pipfile", "poetry.lock")
        val forbiddenExts = setOf("py", "pyc", "pyi", "pyw", "java", "js", "ts", "tsx", "jsx", "go", "rs", "rb", "php", "c", "cpp", "cs")
        val violations = mutableListOf<String>()
        val pyInvocation = Regex("""(?:ProcessBuilder\([^)]*|Runtime\.getRuntime\(\)\.exec\([^)]*)["']python[23]?["']""")

        for (dirName in productDirs) {
            val base = layout.projectDirectory.dir(dirName).asFile
            if (!base.exists()) continue
            base.walkTopDown()
                .onEnter { d -> d.name != "build" && d.name != ".gradle" }
                .filter { it.isFile }
                .forEach { file ->
                    val lower = file.name.lowercase()
                    val ext = file.extension.lowercase()
                    val rel = file.relativeTo(layout.projectDirectory.asFile).path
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
        }
        println("ZERO_PYTHON_PRODUCT_MODULES VIOLATIONS=${violations.size}")
        if (violations.isNotEmpty()) {
            throw GradleException("Python or non-Kotlin/SQL source forbidden in product modules: $violations")
        }
    }
}

tasks.register("auditCorePurity") {
    group = "verification"
    description = "Enforces F-01 0/52 FORBIDDEN_TOKENS and domain/statute purity across all :core-layer0 sources"
    doLast {
        val forbidden52 = listOf(
            "finance.v1", "plant_qa.v1", "commercial.v1", "rd_eco.v1", "msa_legal.v1", "kr_statutory.v1", "epc_trade.v1",
            "AP_TRADE", "AR_TRADE", "VAT_OUTPUT", "VAT_INPUT", "GRNI_CLEARING", "UNBILLED_SHIPPED",
            "APInvoiceClear", "APInvoicePost", "SEAT_AP_LEAD", "SEAT_SCM_LEAD", "SEAT_CFO", "SEAT_CEO",
            "LotQuarantine", "ShipmentRelease", "EngineeringChangeOrder", "SubcontractToolingPO", "MSAContract", "SKU-", "한빛정밀",
            "COMM_ACT_398", "comm398", "TAX_ACT_52", "KIFRS_1024", "TWO_THIRDS_TOTAL",
            "TAX_NTBA_5", "CIVIL_ACT_161", "BANK_KFTC", "HOMETAX", "ALIMTALK", "HWP_UPLOAD",
            "PIPA", "PIPA17", "pipa17", "PIPA27", "pipa27", "판매장려금", "가단가", "수정세금계산서", "에누리", "상계", "하도급", "상법",
            "BOOK_10Y", "SLIP_5Y", "SUBCONTRACT_3Y",
        )
        val extraDomainGuards = listOf("fin.ap_voucher", "FIN-AP", "FINANCE_APPROVER", "인사발령", "popbill", "barobill", "douzone", "modusign")
        val coreSrcDir = layout.projectDirectory.dir("core-layer0/src").asFile
        val files = coreSrcDir.walkTopDown().filter { it.isFile }.toList()
        val hits = mutableListOf<String>()
        for (f in files) {
            val rel = f.relativeTo(layout.projectDirectory.asFile).path
            val text = f.readText()
            for (tok in forbidden52) {
                if (text.contains(tok)) hits.add("$rel:FORBIDDEN_52:$tok")
            }
            val lower = text.lowercase()
            for (tok in extraDomainGuards) {
                if (lower.contains(tok.lowercase())) hits.add("$rel:EXTRA_DOMAIN:$tok")
            }
        }
        println("CORE_PURITY_FILES=${files.size} VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) {
            throw GradleException("Layer-0 F-01 purity violations detected: $hits")
        }
    }
}

tasks.register("auditRepoHygiene") {
    group = "verification"
    description = "Enforces zero secrets, personal emails, local host paths, or private data leaks across repo files"
    doLast {
        val ignoredDirs = setOf(".git", ".gradle", "build", ".pgdata", ".idea", ".vscode")
        val textExtensions = setOf("kt", "kts", "sql", "md", "yml", "yaml", "sh", "properties", "txt", "xml", "json", "toml", "gradle", "sha256")
        val extraTextNames = setOf("gradlew", "gradlew.bat", ".gitignore", "CODEOWNERS")
        val secretAndPathPatterns = listOf(
            "HOST_USER_PATH" to Regex("/" + "(?:Users|home)/[A-Za-z0-9._-]+"),
            "INTERNAL_URI" to Regex("(?:file://" + "/|conversation://)[A-Za-z0-9._-]+"),
            "EMAIL_ADDRESS" to Regex("[A-Za-z0-9._%+-]+@" + "[A-Za-z0-9.-]+\\.[A-Za-z]{2,}", RegexOption.IGNORE_CASE),
            "GITHUB_TOKEN" to Regex("gh[pous]_" + "[A-Za-z0-9]{16,}"),
            "AWS_ACCESS_KEY" to Regex("AKIA" + "[0-9A-Z]{16}"),
            "PRIVATE_KEY_BLOCK" to Regex("-----BEGIN [A-Z ]*PRIVATE " + "KEY-----"),
            "ANTHROPIC_KEY" to Regex("sk-ant-" + "[A-Za-z0-9_-]{12,}"),
            "GOOGLE_API_KEY" to Regex("AIza" + "[0-9A-Za-z_-]{20,}"),
            "BEARER_TOKEN" to Regex("Bearer " + "(?!caller-must-be-stripped\\b)[A-Za-z0-9._-]{20,}"),
            "SLACK_TOKEN" to Regex("xox[baprs]-" + "[A-Za-z0-9-]{10,}"),
        )
        val rootDir = layout.projectDirectory.asFile
        val hits = mutableListOf<String>()
        var scanned = 0
        rootDir.walkTopDown()
            .onEnter { d -> d.name !in ignoredDirs }
            .filter { it.isFile && (it.extension.lowercase() in textExtensions || it.name in extraTextNames) }
            .forEach { file ->
                scanned++
                val rel = file.relativeTo(rootDir).path
                val content = file.readText()
                for ((label, rx) in secretAndPathPatterns) {
                    if (rx.containsMatchIn(content)) {
                        hits.add("$rel:$label")
                    }
                }
            }
        println("REPO_HYGIENE_SCANNED=$scanned VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) {
            throw GradleException("Repository secret/path/email hygiene violations: $hits")
        }
    }
}

tasks.register("auditSingleWriterLedger") {
    group = "verification"
    description = "Fails build if any non-:core-layer0 src/main source writes core ledger/seal/pii_vault tables or defines duplicate T3Atomic* writers"
    doLast {
        // KNOWN_DEFECT_1_REMOVE_IN_PR12: Only this single pre-existing Wave-2 helper (pinned by exact SHA-256) is allowlisted until PR #12 folds it into :core-layer0.
        val knownDefectAllowlist = mapOf(
            "approval-desk/src/main/kotlin/kr/ai/os/approval/T3AtomicHelper.kt" to
                "cd4147969de40a248db0fa8fd7e75ce1522207473625d69f728ecd396c3da947",
        )
        val qIdent = """(?:"?[a-zA-Z0-9_]+"?\s*\.\s*)?"?[a-zA-Z0-9_]+"?"""
        val coreTarget = """(?:"?(?:t3|pii_vault)"?\s*\.\s*"?[a-zA-Z0-9_]+"?|(?:"?public"?\s*\.\s*)?"?(?:b1_[a-zA-Z0-9_]+|ledger_[a-zA-Z0-9_]+|seal(?:ed)?_[a-zA-Z0-9_]+|event|ledger_leg|lot_genealogy|record_head|balance_current|balance_period|evidence_object|record_unique_lock)"?)"""
        val coreWriteRx = Regex(
            """\b(?:INSERT\s+INTO|UPDATE(?:\s+ONLY)?|DELETE\s+FROM(?:\s+ONLY)?|MERGE\s+INTO|TRUNCATE(?:\s+TABLE)?(?:\s+(?:ONLY\s+)?$qIdent\s*,)*(?:\s+ONLY)?)\s+$coreTarget\b|\bCOPY(?:\s+ONLY)?\s+$coreTarget(?:\s*\([^)]*\))?\s+FROM\b""",
            RegexOption.IGNORE_CASE,
        )
        val duplicateWriterDeclRx = Regex("""\b(?:object|class|interface|typealias)\s+T3Atomic[A-Za-z0-9_]*""")
        val externalT3AtomicRefRx = Regex("""\bT3Atomic[A-Za-z0-9_]*""")

        fun sha256Hex(bytes: ByteArray): String =
            java.security.MessageDigest.getInstance("SHA-256")
                .digest(bytes)
                .joinToString("") { "%02x".format(it) }

        fun stripCommentsPreservingStrings(text: String, isSql: Boolean): String {
            val out = StringBuilder(text.length)
            var i = 0
            val n = text.length
            while (i < n) {
                val c = text[i]
                if (isSql) {
                    if (i + 1 < n && c == '-' && text[i + 1] == '-') {
                        while (i < n && text[i] != '\n') {
                            out.append(' ')
                            i++
                        }
                    } else if (i + 1 < n && c == '/' && text[i + 1] == '*') {
                        out.append("  ")
                        i += 2
                        while (i < n && !(i + 1 < n && text[i] == '*' && text[i + 1] == '/')) {
                            out.append(if (text[i] == '\n') '\n' else ' ')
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
                            if (text[i] == '\'' && i + 1 < n && text[i + 1] == '\'') {
                                out.append("''")
                                i += 2
                            } else if (text[i] == '\'') {
                                out.append('\'')
                                i++
                                break
                            } else {
                                out.append(text[i])
                                i++
                            }
                        }
                    } else if (c == '"') {
                        out.append('"')
                        i++
                        while (i < n) {
                            if (text[i] == '"' && i + 1 < n && text[i + 1] == '"') {
                                out.append("\"\"")
                                i += 2
                            } else if (text[i] == '"') {
                                out.append('"')
                                i++
                                break
                            } else {
                                out.append(text[i])
                                i++
                            }
                        }
                    } else {
                        out.append(c)
                        i++
                    }
                } else {
                    if (i + 1 < n && c == '/' && text[i + 1] == '/') {
                        while (i < n && text[i] != '\n') {
                            out.append(' ')
                            i++
                        }
                    } else if (i + 1 < n && c == '/' && text[i + 1] == '*') {
                        var depth = 1
                        out.append("  ")
                        i += 2
                        while (i < n && depth > 0) {
                            if (i + 1 < n && text[i] == '/' && text[i + 1] == '*') {
                                depth++
                                out.append("  ")
                                i += 2
                            } else if (i + 1 < n && text[i] == '*' && text[i + 1] == '/') {
                                depth--
                                out.append("  ")
                                i += 2
                            } else {
                                out.append(if (text[i] == '\n') '\n' else ' ')
                                i++
                            }
                        }
                    } else if (i + 2 < n && c == '"' && text[i + 1] == '"' && text[i + 2] == '"') {
                        out.append("\"\"\"")
                        i += 3
                        while (i < n && !(i + 2 < n && text[i] == '"' && text[i + 1] == '"' && text[i + 2] == '"')) {
                            out.append(text[i])
                            i++
                        }
                        if (i < n) {
                            out.append("\"\"\"")
                            i += 3
                        }
                    } else if (c == '"') {
                        out.append('"')
                        i++
                        while (i < n && text[i] != '"') {
                            if (text[i] == '\\' && i + 1 < n) {
                                out.append(text[i]).append(text[i + 1])
                                i += 2
                            } else {
                                out.append(text[i])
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
                        while (i < n && text[i] != '\'') {
                            if (text[i] == '\\' && i + 1 < n) {
                                out.append(text[i]).append(text[i + 1])
                                i += 2
                            } else {
                                out.append(text[i])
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

        fun detectViolations(rel: String, raw: String, isSql: Boolean): List<String> {
            val cleaned = stripCommentsPreservingStrings(raw, isSql)
            val sqlSurface = if (isSql) {
                cleaned
            } else {
                cleaned
                    .replace("\\\"", "\"")
                    .replace(Regex("\"\\s*\\+\\s*\""), "")
                    .replace(Regex("""/\*.*?\*/""", setOf(RegexOption.DOT_MATCHES_ALL)), " ")
                    .replace(Regex("""--[^\n]*"""), " ")
            }
            val found = mutableListOf<String>()
            for (m in coreWriteRx.findAll(sqlSurface)) {
                found.add("$rel:EXTERNAL_CORE_LEDGER_WRITE:${m.value.replace(Regex("""\s+"""), " ")}")
            }
            for (m in duplicateWriterDeclRx.findAll(cleaned)) {
                found.add("$rel:DUPLICATE_T3_ATOMIC_WRITER:${m.value}")
            }
            if (!rel.startsWith("approval-desk/src/main/kotlin/kr/ai/os/approval/")) {
                for (m in externalT3AtomicRefRx.findAll(cleaned)) {
                    found.add("$rel:EXTERNAL_T3_ATOMIC_REF:${m.value}")
                }
            }
            return found
        }

        val rootDir = layout.projectDirectory.asFile
        val settingsText = File(rootDir, "settings.gradle.kts").readText()
        val nonCoreModules = Regex(""":([a-zA-Z0-9_-]+)""")
            .findAll(settingsText)
            .map { it.groupValues[1] }
            .filter { it != "core-layer0" }
            .toList()

        val hits = mutableListOf<String>()
        var scanned = 0
        var allowlistedSeen = 0
        for (mod in nonCoreModules) {
            val mainDir = File(rootDir, "$mod/src/main")
            if (!mainDir.exists()) continue
            mainDir.walkTopDown()
                .filter { it.isFile && (it.extension == "kt" || it.extension == "sql") }
                .forEach { f ->
                    scanned++
                    val rel = f.relativeTo(rootDir).path
                    val rawBytes = f.readBytes()
                    val fileHits = detectViolations(rel, rawBytes.toString(Charsets.UTF_8), f.extension == "sql")
                    if (fileHits.isNotEmpty()) {
                        val expectedSha = knownDefectAllowlist[rel]
                        if (expectedSha != null) {
                            allowlistedSeen++
                            val actualSha = sha256Hex(rawBytes)
                            if (actualSha != expectedSha) {
                                hits.add("$rel:ALLOWLIST_FINGERPRINT_MISMATCH:expected=$expectedSha,actual=$actualSha")
                            }
                        } else {
                            hits.addAll(fileHits)
                        }
                    }
                }
        }
        if (allowlistedSeen != knownDefectAllowlist.size) {
            hits.add("ALLOWLIST_DRIFT:expected=${knownDefectAllowlist.size},observed=$allowlistedSeen")
        }

        // Self-check negative probes proving un-allowlisted writes & comment/quote/concat bypasses fail the guard
        val negativeProbes = listOf(
            Triple("layer1-accounting/src/main/kotlin/FakeWriter.kt", """conn.prepareStatement("INSERT INTO t3.sealed_act (act_id) VALUES (?)")""", false),
            Triple("onboarding-sbs-ingest/src/main/kotlin/FakeEvent.kt", """conn.prepareStatement("UPDATE public.event SET status = 'X'")""", false),
            Triple("memory-engine/src/main/kotlin/FakeLedger.kt", """conn.prepareStatement("DELETE FROM ledger_leg WHERE entity_id = ?")""", false),
            Triple("model-gateway-harness/src/main/kotlin/FakeB1.kt", """conn.prepareStatement("TRUNCATE b1_ledger")""", false),
            Triple("cpa-verifier/src/main/kotlin/FakeSeal.kt", """conn.prepareStatement("INSERT INTO seal_log VALUES (1)")""", false),
            Triple("approval-desk/src/main/kotlin/kr/ai/os/approval/SecondWriter.kt", "internal object T3AtomicShadowWriter { fun write() {} }", false),
            Triple("layer1-accounting/src/main/kotlin/CommentBypass.kt", """val u = "https://x"; st.execute("INSERT INTO t3.sealed_act VALUES (1)")""", false),
            Triple("layer1-accounting/src/main/kotlin/QuoteBypass.kt", """st.execute("INSERT INTO \"t3\".\"sealed_act\" (act_id) VALUES (?)")""", false),
            Triple("layer1-accounting/src/main/kotlin/MergeBypass.kt", """st.execute("MERGE INTO public.event USING s ON false WHEN NOT MATCHED THEN INSERT (event_id) VALUES (1)")""", false),
            Triple("layer1-accounting/src/main/kotlin/TruncBypass.kt", """st.execute("TRUNCATE TABLE foo, t3.entity_chain_head")""", false),
            Triple("layer1-accounting/src/main/kotlin/CopyBypass.kt", """st.execute("COPY public.ledger_leg FROM STDIN")""", false),
            Triple("layer1-accounting/src/main/kotlin/PiiBypass.kt", """st.execute("DELETE FROM pii_vault.dek WHERE entity_id = ?")""", false),
            Triple("layer1-accounting/src/main/kotlin/ConcatBypass.kt", """st.execute("INSERT INTO " + "t3.sealed_act VALUES (1)")""", false),
            Triple("layer1-accounting/src/main/resources/sql/bypass.sql", "SELECT '--x';\nINSERT INTO t3.sealed_act (act_id) VALUES ('a');", true),
        )
        for ((probeRel, probeSrc, probeSql) in negativeProbes) {
            val detected = detectViolations(probeRel, probeSrc, probeSql)
            if (detected.isEmpty()) {
                throw GradleException("auditSingleWriterLedger negative self-check failed to block $probeRel")
            }
        }

        println("SINGLE_WRITER_SCANNED=$scanned ALLOWLISTED_KNOWN_DEFECT=$allowlistedSeen VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) {
            throw GradleException("Single-writer core ledger/seal guard violations: $hits")
        }
    }
}

apply(from = "gradle/verification.gradle.kts")

tasks.named("check") {
    dependsOn(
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
        ":core-layer0:check",
        ":adapter-kr-docs:check",
        ":vertical-slice:check",
        ":layer1-accounting:check",
        ":cpa-verifier:check",
        ":memory-engine:check",
        ":approval-desk:check",
        ":model-gateway-harness:check",
        ":onboarding-sbs-ingest:check",
    )
}
