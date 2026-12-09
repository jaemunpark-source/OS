dependencies {
    implementation(project(":core-layer0"))

    testImplementation("org.jetbrains.kotlin:kotlin-test-testng:2.2.21")
    testImplementation("org.testng:testng:7.0.0")
    testImplementation(testFixtures(project(":core-layer0")))
    testImplementation(project(":cpa-verifier"))
    testRuntimeOnly(project(":memory-engine"))
    testRuntimeOnly(testFixtures(project(":memory-engine")))
}

tasks.named("test") {
    mustRunAfter(
        ":core-layer0:test",
        ":adapter-kr-docs:test",
        ":vertical-slice:test",
        ":layer1-accounting:test",
        ":cpa-verifier:test",
        ":memory-engine:test",
    )
}

