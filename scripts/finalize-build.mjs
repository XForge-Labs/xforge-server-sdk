import fs from "node:fs";
import path from "node:path";

const cjsDir = path.resolve(process.cwd(), "dist", "cjs");
fs.mkdirSync(cjsDir, { recursive: true });
fs.writeFileSync(
  path.join(cjsDir, "package.json"),
  JSON.stringify({ type: "commonjs" }, null, 2) + "\n",
  "utf8"
);
