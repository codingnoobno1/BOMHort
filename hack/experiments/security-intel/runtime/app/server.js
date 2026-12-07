// Minimal fixture for E8: identical on Node.js 16, 18, 22 and 24.
// No dependencies, so any difference between the four images comes from the
// base image (runtime + OS), not from the application.
"use strict";
const http = require("http");

const port = Number(process.env.PORT || 3000);
http
  .createServer((req, res) => {
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ node: process.version, platform: process.platform }));
  })
  .listen(port, "127.0.0.1");
