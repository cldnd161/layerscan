plugins {
    application
}

group = "io.layerscan"
version = "0.1.0-SNAPSHOT"

repositories {
    mavenCentral()
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

dependencies {
    implementation("info.picocli:picocli:4.7.6")
    // Java 소스 색인 (SourceIndex). Symbol Solver는 쓰지 않으므로 core만 넣는다.
    implementation("com.github.javaparser:javaparser-core:3.26.4")

    testImplementation(platform("org.junit:junit-bom:5.11.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testImplementation("org.assertj:assertj-core:3.26.3")
}

application {
    mainClass = "io.layerscan.cli.LayerscanCli"
    applicationName = "layerscan"
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
}

tasks.test {
    useJUnitPlatform()
}
