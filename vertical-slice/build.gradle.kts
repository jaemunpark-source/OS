dependencies {
    implementation(project(":core-layer0"))
    implementation(project(":adapter-kr-docs"))
    implementation(project(":memory-engine"))
    implementation(project(":layer1-accounting"))
    implementation(project(":cpa-verifier"))
    implementation(project(":model-gateway-harness"))

    testImplementation(project(":approval-desk"))
    testImplementation("kr.dogfoot:hwpxlib:1.0.9")
    testImplementation("org.jetbrains.kotlin:kotlin-test-testng:2.2.21")
}

tasks.withType<Test>().configureEach {
    useTestNG {
        groupByInstances = true
        preserveOrder = true
    }
}
