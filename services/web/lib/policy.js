// Client for the runtime policy engine (the `policy` container, an OPA server).
//
// decide(input) resolves to {allow, deny[]} or throws. Callers treat a throw
// as a denial: if the policy engine is down, slow, or answers with anything
// unexpected, nothing is painted (fail closed).
function createPolicyClient(url, { timeoutMs = 1000, fetchImpl = fetch } = {}) {
  return {
    url,
    async decide(input) {
      const res = await fetchImpl(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ input }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) throw new Error(`policy engine answered HTTP ${res.status}`);
      const { result } = await res.json();
      if (!result || typeof result.allow !== "boolean" || !Array.isArray(result.deny)) {
        throw new Error("policy engine returned no decision");
      }
      return { allow: result.allow && result.deny.length === 0, deny: result.deny.map(String) };
    },
  };
}

module.exports = { createPolicyClient };
