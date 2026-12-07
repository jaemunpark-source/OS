dependencies {
    implementation(project(":core-layer0"))
    implementation(project(":adapter-kr-docs"))

    testImplementation(project(":memory-engine"))
    testImplementation(project(":layer1-accounting"))
    testImplementation(project(":cpa-verifier"))
    testImplementation(project(":approval-desk"))
    testImplementation(project(":model-gateway-harness"))
    testImplementation("kr.dogfoot:hwpxlib:1.0.9")
    testImplementation("org.jetbrains.kotlin:kotlin-test-testng:2.2.21")
}

tasks.withType<Test>().configureEach {
    useTestNG {
        groupByInstances = true
        preserveOrder = true
    }
}
