dependencies {
    implementation(project(":core-layer0"))

    testImplementation("org.jetbrains.kotlin:kotlin-test-testng:2.2.21")
}

tasks.named<Jar>("jar") {
    manifest {
        attributes["Main-Class"] = "kr.ai.os.cpa.Sw01VerifierCliMain"
    }
}
