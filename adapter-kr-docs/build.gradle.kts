dependencies {
    implementation(project(":core-layer0"))
    implementation("kr.dogfoot:hwpxlib:1.0.9")
    implementation("org.apache.poi:poi:5.3.0")
    implementation("org.apache.poi:poi-ooxml:5.3.0")

    testImplementation("org.jetbrains.kotlin:kotlin-test-testng:2.2.21")
    testImplementation("com.code-intelligence:jazzer-api:0.22.1")
}

tasks.register<JavaExec>("fuzzKrDocs") {
    group = "verification"
    description = "Runs the continuous Jazzer-API adversarial fuzz harness against :adapter-kr-docs parsers (override --args='<iterations> <seed>')"
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set("kr.ai.os.ingest.KrDocsFuzzRunnerMain")
    args("1000", "20261207")
}
