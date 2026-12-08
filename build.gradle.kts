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
    description = "Fails build if any non-owning src/main source writes tables owned by another module in contracts/module_registry.json or defines duplicate T3Atomic* writers"
    doLast {
        val rootDir = layout.projectDirectory.asFile
        val registryFile = File(rootDir, "contracts/module_registry.json")
        @Suppress("UNCHECKED_CAST")
        val registry = groovy.json.JsonSlurper().parseText(registryFile.readText()) as Map<String, Any?>
        @Suppress("UNCHECKED_CAST")
        val liveModules = registry["live_modules"] as List<Map<String, Any?>>

        val canonicalTableOwner = mutableMapOf<String, String>()
        val schemaDefaultOwner = mutableMapOf<String, String>()
        val unqualifiedCoreTables = mutableSetOf<String>()
        for (mod in liveModules) {
            val dir = mod["directory"] as String
            @Suppress("UNCHECKED_CAST")
            val ownedSchemas = (mod["owned_schemas"] as? List<*>)?.map { it.toString().lowercase() } ?: emptyList()
            for (schema in ownedSchemas) {
                schemaDefaultOwner[schema] = dir
            }
            @Suppress("UNCHECKED_CAST")
            val ownedTables = (mod["table_write_ownership"] as? List<*>)?.map { it.toString().lowercase() } ?: emptyList()
            for (tbl in ownedTables) {
                // :core-layer0 is authoritative for public.*, t3.*, and pii_vault.* even while Lane (4)/(5) transitional claims exist.
                if (dir == "core-layer0" || !canonicalTableOwner.containsKey(tbl)) {
                    canonicalTableOwner[tbl] = dir
                }
                if (dir == "core-layer0" && tbl.startsWith("public.")) {
                    unqualifiedCoreTables.add(tbl.removePrefix("public."))
                }
            }
        }

        // Explicit named transitional exemptions for untouched parallel Lane (4) & Lane (5) files ONLY.
        // Removal condition:
        //  - Lane (4) post-Serial-#2 rebase migrates KoreanAccountingCoreService & KoreanAspOutboxFirewall onto WriteGateTx helpers.
        //  - Lane (5) post-Serial-#2 rebase migrates OnboardingSbsIngestModule onto WriteGate.upsertMirrorSyncWatermarkUtc.
        // ZERO exemptions are permitted for :approval-desk or any other module.
        val transitionalParallelExemptions: Map<String, Set<String>> = mapOf(
            "layer1-accounting/src/main/kotlin/kr/ai/os/accounting/KoreanAccountingCoreService.kt" to setOf(
                "public.record_link",
                "public.leg_settlement_alloc",
            ),
            "layer1-accounting/src/main/kotlin/kr/ai/os/accounting/KoreanAspOutboxFirewall.kt" to setOf(
                "public.outbound_dispatch_outbox",
                "public.staged_proposal",
                "public.leg_settlement_alloc",
                "public.record_link",
            ),
            "onboarding-sbs-ingest/src/main/kotlin/kr/ai/os/onboarding/OnboardingSbsIngestModule.kt" to setOf(
                "public.mirror_sync_watermark",
            ),
        )

        val qIdent = """(?:"?[a-zA-Z0-9_]+"?\s*\.\s*)?"?[a-zA-Z0-9_]+"?"""
        val coreTarget = """(?:"?(?:t3|pii_vault)"?\s*\.\s*"?[a-zA-Z0-9_]+"?|(?:"?public"?\s*\.\s*)?"?(?:b1_[a-zA-Z0-9_]+|ledger_[a-zA-Z0-9_]+|seal(?:ed)?_[a-zA-Z0-9_]+|event|ledger_leg|lot_genealogy|record_head|balance_current|balance_period|evidence_object|record_unique_lock)"?)"""
        val coreWriteRx = Regex(
            """\b(?:INSERT\s+INTO|UPDATE(?:\s+ONLY)?|DELETE\s+FROM(?:\s+ONLY)?|MERGE\s+INTO|TRUNCATE(?:\s+TABLE)?(?:\s+(?:ONLY\s+)?$qIdent\s*,)*(?:\s+ONLY)?)\s+$coreTarget\b|\bCOPY(?:\s+ONLY)?\s+$coreTarget(?:\s*\([^)]*\))?\s+FROM\b""",
            RegexOption.IGNORE_CASE,
        )
        val triggerHeaderRx = Regex(
            """\b(?:BEFORE|AFTER|INSTEAD\s+OF)\s+(?:INSERT|UPDATE|DELETE|TRUNCATE)(?:\s+OR\s+(?:INSERT|UPDATE|DELETE|TRUNCATE))*(?:\s+OF\s+[^;\n]+?)?\s+ON\s+$qIdent""",
            RegexOption.IGNORE_CASE,
        )
        val onConflictDoUpdateRx = Regex(
            """\bON\s+CONFLICT(?:\s*\([^)]*\))?(?:\s+WHERE\s+[^;\n]+?)?\s+DO\s+UPDATE\s+SET\b""",
            RegexOption.IGNORE_CASE,
        )
        val policyForRx = Regex("""\bFOR\s+(?:SELECT|INSERT|UPDATE|DELETE|ALL)\b""", RegexOption.IGNORE_CASE)
        val grantRevokeRx = Regex(
            """\b(?:GRANT|REVOKE)\s+[^;\n]+?\s+ON\s+(?:ALL\s+TABLES\s+IN\s+SCHEMA\s+|TABLE\s+|SCHEMA\s+)?$qIdent""",
            RegexOption.IGNORE_CASE,
        )
        val dmlSingleTargetRx = Regex(
            """\b(?:INSERT\s+INTO|UPDATE(?:\s+ONLY)?|DELETE\s+FROM(?:\s+ONLY)?|MERGE\s+INTO)\s+($qIdent)\b|\bCOPY(?:\s+ONLY)?\s+($qIdent)(?:\s*\([^)]*\))?\s+FROM\b""",
            RegexOption.IGNORE_CASE,
        )
        val truncateListRx = Regex(
            """\bTRUNCATE(?:\s+TABLE)?\s+((?:(?:ONLY\s+)?$qIdent\s*,\s*)*(?:ONLY\s+)?$qIdent)\b""",
            RegexOption.IGNORE_CASE,
        )
        val duplicateWriterDeclRx = Regex("""\b(?:object|class|interface|typealias)\s+T3Atomic[A-Za-z0-9_]*""")
        val externalT3AtomicRefRx = Regex("""\bT3Atomic[A-Za-z0-9_]*""")

        fun normalizeSqlTarget(rawTarget: String): String =
            rawTarget.replace("\"", "").replace(Regex("""\s+"""), "").lowercase()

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

        fun detectViolations(
            modDir: String,
            rel: String,
            raw: String,
            isSql: Boolean,
            exemptedCounter: IntArray? = null,
        ): List<String> {
            val cleaned = stripCommentsPreservingStrings(raw, isSql)
            val rawSqlSurface = if (isSql) {
                cleaned
            } else {
                cleaned
                    .replace("\\\"", "\"")
                    .replace(Regex("\"\\s*\\+\\s*\""), "")
                    .replace(Regex("""/\*.*?\*/""", setOf(RegexOption.DOT_MATCHES_ALL)), " ")
                    .replace(Regex("""--[^\n]*"""), " ")
            }
            val sqlSurface = rawSqlSurface
                .replace(triggerHeaderRx, " ")
                .replace(onConflictDoUpdateRx, " ")
                .replace(policyForRx, " ")
                .replace(grantRevokeRx, " ")

            val found = mutableListOf<String>()
            if (modDir != "core-layer0") {
                for (m in coreWriteRx.findAll(sqlSurface)) {
                    found.add("$rel:EXTERNAL_CORE_LEDGER_WRITE:${m.value.replace(Regex("""\s+"""), " ")}")
                }
                for (m in duplicateWriterDeclRx.findAll(cleaned)) {
                    found.add("$rel:DUPLICATE_T3_ATOMIC_WRITER:${m.value}")
                }
                for (m in externalT3AtomicRefRx.findAll(cleaned)) {
                    found.add("$rel:EXTERNAL_T3_ATOMIC_REF:${m.value}")
                }
            }

            val writeTargets = mutableListOf<String>()
            for (m in dmlSingleTargetRx.findAll(sqlSurface)) {
                val rawTarget = m.groupValues[1].ifEmpty { m.groupValues[2] }
                if (rawTarget.isNotBlank()) writeTargets.add(normalizeSqlTarget(rawTarget))
            }
            for (m in truncateListRx.findAll(sqlSurface)) {
                val listExpr = m.groupValues[1]
                for (part in listExpr.split(',')) {
                    val cleanedPart = part.trim().replace(Regex("""^ONLY\s+""", RegexOption.IGNORE_CASE), "")
                    if (cleanedPart.isNotBlank()) writeTargets.add(normalizeSqlTarget(cleanedPart))
                }
            }

            val allowedTransitional = transitionalParallelExemptions[rel] ?: emptySet()
            for (target in writeTargets) {
                val qualified = when {
                    '.' in target -> target
                    target in unqualifiedCoreTables -> "public.$target"
                    else -> continue
                }
                val schema = qualified.substringBefore('.')
                val ownerDir = canonicalTableOwner[qualified] ?: schemaDefaultOwner[schema] ?: continue
                if (ownerDir != modDir) {
                    if (qualified in allowedTransitional) {
                        if (exemptedCounter != null) exemptedCounter[0]++
                    } else {
                        found.add("$rel:FOREIGN_TABLE_WRITE:$qualified(owner=$ownerDir,writer=$modDir)")
                    }
                }
            }
            return found
        }

        val settingsText = File(rootDir, "settings.gradle.kts").readText()
        val allModules = Regex(""":([a-zA-Z0-9_-]+)""")
            .findAll(settingsText)
            .map { it.groupValues[1] }
            .toList()

        val hits = mutableListOf<String>()
        var scanned = 0
        val transitionalHits = intArrayOf(0)
        for (mod in allModules) {
            val mainDir = File(rootDir, "$mod/src/main")
            if (!mainDir.exists()) continue
            mainDir.walkTopDown()
                .filter { it.isFile && (it.extension == "kt" || it.extension == "sql") }
                .forEach { f ->
                    scanned++
                    val rel = f.relativeTo(rootDir).path
                    val rawText = f.readText(Charsets.UTF_8)
                    hits.addAll(detectViolations(mod, rel, rawText, f.extension == "sql", transitionalHits))
                }
        }

        // Negative self-check probes proving external core writes, foreign module writes, and :approval-desk bypasses fail immediately.
        val negativeProbes = listOf(
            Triple("layer1-accounting", "layer1-accounting/src/main/kotlin/FakeWriter.kt" to false, """conn.prepareStatement("INSERT INTO t3.sealed_act (act_id) VALUES (?)")"""),
            Triple("onboarding-sbs-ingest", "onboarding-sbs-ingest/src/main/kotlin/FakeEvent.kt" to false, """conn.prepareStatement("UPDATE public.event SET status = 'X'")"""),
            Triple("memory-engine", "memory-engine/src/main/kotlin/FakeLedger.kt" to false, """conn.prepareStatement("DELETE FROM ledger_leg WHERE entity_id = ?")"""),
            Triple("model-gateway-harness", "model-gateway-harness/src/main/kotlin/FakeB1.kt" to false, """conn.prepareStatement("TRUNCATE b1_ledger")"""),
            Triple("cpa-verifier", "cpa-verifier/src/main/kotlin/FakeSeal.kt" to false, """conn.prepareStatement("INSERT INTO seal_log VALUES (1)")"""),
            Triple("approval-desk", "approval-desk/src/main/kotlin/kr/ai/os/approval/SecondWriter.kt" to false, "internal object T3AtomicShadowWriter { fun write() {} }"),
            Triple("layer1-accounting", "layer1-accounting/src/main/kotlin/CommentBypass.kt" to false, """val u = "https://x"; st.execute("INSERT INTO t3.sealed_act VALUES (1)")"""),
            Triple("layer1-accounting", "layer1-accounting/src/main/kotlin/QuoteBypass.kt" to false, """st.execute("INSERT INTO \"t3\".\"sealed_act\" (act_id) VALUES (?)")"""),
            Triple("layer1-accounting", "layer1-accounting/src/main/kotlin/MergeBypass.kt" to false, """st.execute("MERGE INTO public.event USING s ON false WHEN NOT MATCHED THEN INSERT (event_id) VALUES (1)")"""),
            Triple("layer1-accounting", "layer1-accounting/src/main/kotlin/TruncBypass.kt" to false, """st.execute("TRUNCATE TABLE foo, t3.entity_chain_head")"""),
            Triple("layer1-accounting", "layer1-accounting/src/main/kotlin/CopyBypass.kt" to false, """st.execute("COPY public.ledger_leg FROM STDIN")"""),
            Triple("layer1-accounting", "layer1-accounting/src/main/kotlin/PiiBypass.kt" to false, """st.execute("DELETE FROM pii_vault.dek WHERE entity_id = ?")"""),
            Triple("layer1-accounting", "layer1-accounting/src/main/kotlin/ConcatBypass.kt" to false, """st.execute("INSERT INTO " + "t3.sealed_act VALUES (1)")"""),
            Triple("layer1-accounting", "layer1-accounting/src/main/resources/sql/bypass.sql" to true, "SELECT '--x';\nINSERT INTO t3.sealed_act (act_id) VALUES ('a');"),
            // B-01 :approval-desk zero-exemption negative self-check probes:
            Triple("approval-desk", "approval-desk/src/main/kotlin/kr/ai/os/approval/ProbeStagedProposal.kt" to false, """st.execute("UPDATE public.staged_proposal SET status = 'APPROVED'")"""),
            Triple("approval-desk", "approval-desk/src/main/kotlin/kr/ai/os/approval/ProbeQuotaPolicy.kt" to false, """st.execute("INSERT INTO public.quota_policy (policy_id) VALUES (?)")"""),
            Triple("approval-desk", "approval-desk/src/main/kotlin/kr/ai/os/approval/ProbeEntitlement.kt" to false, """st.execute("UPDATE public.entitlement_module SET valid_to_seq = 1")"""),
            Triple("approval-desk", "approval-desk/src/main/kotlin/kr/ai/os/approval/ProbeBlanketMandate.kt" to false, """st.execute("UPDATE b3a_blanket_mandate SET valid_to_seq = 2")"""),
            Triple("approval-desk", "approval-desk/src/main/kotlin/kr/ai/os/approval/ProbeOutbox.kt" to false, """st.execute("UPDATE public.outbound_dispatch_outbox SET status = 'HELD_UNWIND'")"""),
            Triple("approval-desk", "approval-desk/src/main/kotlin/kr/ai/os/approval/ProbeBrainDocs.kt" to false, """st.execute("UPDATE brain.memory_docs SET status = 'REVOKED'")"""),
        )
        for ((probeMod, probeMeta, probeSrc) in negativeProbes) {
            val (probeRel, probeSql) = probeMeta
            val detected = detectViolations(probeMod, probeRel, probeSrc, probeSql)
            if (detected.isEmpty()) {
                throw GradleException("auditSingleWriterLedger negative self-check failed to block $probeRel")
            }
        }
        // Positive self-check verifying DDL trigger/policy/ON CONFLICT clauses do not false-positive.
        val benignSql = """
            CREATE TRIGGER trg_demo BEFORE UPDATE OR DELETE ON approval_desk.splitting_spend_ledger FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();
            CREATE POLICY pol_demo ON approval_desk.entity_shadow_policy FOR UPDATE USING (true);
            INSERT INTO approval_desk.entity_shadow_policy (entity_id) VALUES ('E1') ON CONFLICT (entity_id) DO UPDATE SET application_frozen = FALSE;
        """.trimIndent()
        val benignViolations = detectViolations("approval-desk", "approval-desk/src/main/resources/sql/benign.sql", benignSql, true)
        if (benignViolations.isNotEmpty()) {
            throw GradleException("auditSingleWriterLedger positive self-check false-positived: $benignViolations")
        }

        println("SINGLE_WRITER_SCANNED=$scanned REGISTRY_TABLES=${canonicalTableOwner.size} TRANSITIONAL_PARALLEL_EXEMPT=${transitionalHits[0]} VIOLATIONS=${hits.size}")
        if (hits.isNotEmpty()) {
            throw GradleException("Single-writer table ownership guard violations: $hits")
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
        "emitReleaseProfileReport",
    )
}
