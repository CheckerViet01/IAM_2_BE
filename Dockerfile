# Multi-stage Dockerfile (non-root user) for iam-service
FROM maven:3.9.9-eclipse-temurin-21-alpine AS build
WORKDIR /app
COPY iam-security-starter ./iam-security-starter
RUN mvn -f iam-security-starter/pom.xml install -DskipTests -q
COPY IAM_2_BE/pom.xml ./IAM_2_BE/pom.xml
COPY IAM_2_BE/src ./IAM_2_BE/src
RUN mvn -f IAM_2_BE/pom.xml package -DskipTests -Djava.version=21 -q

FROM eclipse-temurin:21-jre-alpine
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
WORKDIR /app
COPY --from=build /app/IAM_2_BE/target/*.jar app.jar
RUN chown -R appuser:appgroup /app
USER appuser
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
