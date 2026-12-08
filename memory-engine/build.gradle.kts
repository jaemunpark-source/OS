plugins {
    `java-test-fixtures`
}

dependencies {
    implementation(project(":core-layer0"))

    testFixturesImplementation(project(":core-layer0"))
    testFixturesImplementation(testFixtures(project(":core-layer0")))

    testImplementation("org.jetbrains.kotlin:kotlin-test-testng:2.2.21")
}
