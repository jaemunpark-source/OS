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
    description = "Enforces ZERO Python files or Python subprocess usage inside product code modules"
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
        val violations = mutableListOf<String>()
        val pyInvocation = Regex("""ProcessBuilder\([^)]*["']python[23]?["']""")

        for (dirName in productDirs) {
            val base = layout.projectDirectory.dir(dirName).asFile
            if (!base.exists()) continue
            base.walkTopDown()
                .onEnter { d -> d.name != "build" && d.name != ".gradle" }
                .filter { it.isFile }
                .forEach { file ->
                    val lower = file.name.lowercase()
                    val rel = file.relativeTo(layout.projectDirectory.asFile).path
                    if (lower.endsWith(".py") || lower.endsWith(".pyc") || lower.endsWith(".pyi") ||
                        lower in forbiddenNames || (lower.startsWith("requirements") && lower.endsWith(".txt"))
                    ) {
                        violations.add("PYTHON_FILE:$rel")
                    }
                    if (lower.endsWith(".kt") && pyInvocation.containsMatchIn(file.readText())) {
                        violations.add("PYTHON_SUBPROCESS:$rel")
                    }
                }
        }
        println("ZERO_PYTHON_PRODUCT_MODULES VIOLATIONS=${violations.size}")
        if (violations.isNotEmpty()) {
            throw GradleException("Python forbidden in product modules: $violations")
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
        val textExtensions = setOf("kt", "kts", "sql", "md", "yml", "yaml", "sh", "properties", "txt", "xml")
        val extraTextNames = setOf("gradlew", "gradlew.bat", ".gitignore")
        val secretAndPathPatterns = listOf(
            "HOST_USER_PATH" to Regex("/" + "(?:Users|home)/[A-Za-z0-9._-]+"),
            "INTERNAL_URI" to Regex("(?:file://" + "/|conversation://)[A-Za-z0-9._-]+"),
            "EMAIL_ADDRESS" to Regex("[A-Za-z0-9._%+-]+@" + "[A-Za-z0-9.-]+\\.[A-Za-z]{2,}", RegexOption.IGNORE_CASE),
            "GITHUB_TOKEN" to Regex("gh[pous]_" + "[A-Za-z0-9]{16,}"),
            "AWS_ACCESS_KEY" to Regex("AKIA" + "[0-9A-Z]{16}"),
            "PRIVATE_KEY_BLOCK" to Regex("-----BEGIN [A-Z ]*PRIVATE " + "KEY-----"),
            "ANTHROPIC_KEY" to Regex("sk-ant-" + "[A-Za-z0-9_-]{12,}"),
            "GOOGLE_API_KEY" to Regex("AIza" + "[0-9A-Za-z_-]{20,}"),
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

tasks.named("check") {
    dependsOn(
        "auditLicenses",
        "auditNoPythonInProductModules",
        "auditCorePurity",
        "auditRepoHygiene",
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
