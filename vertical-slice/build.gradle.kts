dependencies {
    implementation(project(":core-layer0"))
    implementation(project(":adapter-kr-docs"))

    testImplementation("kr.dogfoot:hwpxlib:1.0.9")
    testImplementation("org.jetbrains.kotlin:kotlin-test-testng:2.2.21")
}
