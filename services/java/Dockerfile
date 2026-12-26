FROM eclipse-temurin:21-jdk-alpine AS build
WORKDIR /src
COPY Hue.java ./
RUN javac -d /out Hue.java

# Runtime ships a JRE only (HUE009 forbids shipping a JDK).
FROM gcr.io/distroless/java21-debian12:nonroot
LABEL dockerhue.lang=java
COPY --from=build /out /app
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-cp", "/app", "Hue"]
