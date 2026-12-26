// Server-Sent Events fan-out: one message reaches every open wall and phone.
class Broadcaster {
  constructor({ maxClients = 200, heartbeatMs = 15000 } = {}) {
    this.clients = new Set();
    this.maxClients = maxClients;
    this.timer = setInterval(() => this.#write(": ping\n\n"), heartbeatMs);
    this.timer.unref();
  }

  get size() {
    return this.clients.size;
  }

  // Attach a response as a subscriber. Returns false (and answers 503) when
  // the cap is reached, so a crowd of phones can't exhaust the gateway.
  add(req, res, initial = []) {
    if (this.clients.size >= this.maxClients) {
      res.writeHead(503, { "Retry-After": "5", "Content-Type": "text/plain" });
      res.end("too many live viewers, retrying\n");
      return false;
    }
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    res.write("retry: 3000\n\n");
    for (const [event, data] of initial) res.write(frame(event, data));
    this.clients.add(res);
    req.on("close", () => this.clients.delete(res));
    return true;
  }

  send(event, data) {
    this.#write(frame(event, data));
  }

  close() {
    clearInterval(this.timer);
    for (const res of this.clients) res.end();
    this.clients.clear();
  }

  #write(text) {
    for (const res of this.clients) res.write(text);
  }
}

const frame = (event, data) => `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;

module.exports = { Broadcaster, frame };
