dependencies {
    implementation(project(":core-layer0"))
    implementation(project(":onboarding-sbs-ingest"))
    implementation(project(":cpa-verifier"))

    testImplementation("org.jetbrains.kotlin:kotlin-test-testng:2.2.21")
    testImplementation("org.testng:testng:7.0.0")
}

tasks.named("test") {
    mustRunAfter(
        ":core-layer0:test",
        ":adapter-kr-docs:test",
        ":vertical-slice:test",
        ":layer1-accounting:test",
        ":cpa-verifier:test",
        ":memory-engine:test",
        ":approval-desk:test",
        ":model-gateway-harness:test",
        ":onboarding-sbs-ingest:test",
    )
}
