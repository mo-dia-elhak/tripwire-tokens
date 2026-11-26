// A tiny HTTP service protected by the tripwire middleware.
//   1. npx tripwire generate --label demo-api --type api_key --style stripe
//   2. node examples/protect-an-app.mjs
//   3. curl -i -H "Authorization: Bearer <the generated key>" http://127.0.0.1:3000/
import { createServer } from "node:http";
import { Tripwire, consoleSink, createTripwireMiddleware } from "../dist/src/index.js";

const tripwire = new Tripwire({
  dir: process.env.TRIPWIRE_DIR ?? ".tripwire",
  sinks: [consoleSink(process.stdout, "json")],
});

const guard = createTripwireMiddleware({
  tripwire,
  action: "reject",
  onError: (error) => console.error("tripwire inspection failed:", error),
});

const server = createServer((req, res) => {
  guard(req, res, () => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ hello: "world" }));
  });
});

server.listen(3000, "127.0.0.1", () => {
  console.log("protected app on http://127.0.0.1:3000");
});
