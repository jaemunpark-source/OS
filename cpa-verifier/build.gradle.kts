dependencies {
    implementation(project(":core-layer0"))

    testImplementation("org.jetbrains.kotlin:kotlin-test-testng:2.2.21")
}

tasks.named<Jar>("jar") {
    manifest {
        attributes["Main-Class"] = "kr.ai.os.cpa.Sw01VerifierCliMain"
    }
}

tasks.register<JavaExec>("verifySw01Bundle") {
    group = "verification"
    description = "Runs the offline SW01 CPA bundle verifier CLI against a bundle directory (--args=<bundle_dir>)"
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("kr.ai.os.cpa.Sw01VerifierCliMain")
}
