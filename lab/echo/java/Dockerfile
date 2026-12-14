FROM maven:3.9-eclipse-temurin-21-alpine AS builder

WORKDIR /build
COPY pom.xml ./
COPY src ./src
RUN mvn -B -q package -DskipTests

FROM eclipse-temurin:21-jre-alpine

WORKDIR /app
COPY --from=builder /build/target/echo-java.jar /app/echo-java.jar

EXPOSE 8080

ENTRYPOINT ["java", "-Xms64m", "-Xmx256m", "-jar", "/app/echo-java.jar"]
