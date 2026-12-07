dependencies {
    implementation(project(":core-layer0"))

    testImplementation("org.jetbrains.kotlin:kotlin-test-testng:2.2.21")
}

tasks.named("test") {
    mustRunAfter(":core-layer0:test", ":adapter-kr-docs:test", ":vertical-slice:test")
}
