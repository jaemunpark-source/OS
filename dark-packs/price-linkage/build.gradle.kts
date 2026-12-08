dependencies {
    implementation(project(":dark-wall"))

    testImplementation(testFixtures(project(":dark-wall")))
    testImplementation("org.jetbrains.kotlin:kotlin-test-testng:2.2.21")
    testImplementation("org.testng:testng:7.0.0")
}
