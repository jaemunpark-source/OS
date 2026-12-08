plugins {
    `java-test-fixtures`
}

dependencies {
    api("org.jetbrains.kotlin:kotlin-reflect:2.2.21")
    api("com.fasterxml.jackson.module:jackson-module-kotlin:2.18.2")
    api("com.fasterxml.jackson.datatype:jackson-datatype-jsr310:2.18.2")
    api("org.postgresql:postgresql:42.7.5")
    api("com.zaxxer:HikariCP:6.2.1")
    implementation("org.slf4j:slf4j-simple:2.0.16")

    testImplementation("org.jetbrains.kotlin:kotlin-test-testng:2.2.21")
}
