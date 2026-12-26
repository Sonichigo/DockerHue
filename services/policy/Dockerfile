# Runtime policy engine: an OPA server holding policy/runtime.rego.
# Built with the repo root as context (see compose.yaml) so the policy the
# gateway enforces is the same file `make policy-test` unit-tests.
FROM openpolicyagent/opa:1.22.4-static
LABEL dockerhue.lang=policy
COPY policy/runtime.rego services/policy/authz.rego /policy/
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/opa"]
CMD ["run", "--server", "--addr=0.0.0.0:8080", "--authorization=basic", "--disable-telemetry", "--log-level=error", "/policy/runtime.rego", "/policy/authz.rego"]
