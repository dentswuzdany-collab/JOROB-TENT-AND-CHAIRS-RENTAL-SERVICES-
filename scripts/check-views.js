const fs = require("fs");
const path = require("path");
const ejs = require("ejs");

const viewsDir = path.join(__dirname, "..", "views");
const files = fs.readdirSync(viewsDir).filter((file) => file.endsWith(".ejs"));
let failed = false;

for (const file of files) {
  const fullPath = path.join(viewsDir, file);
  try {
    ejs.compile(fs.readFileSync(fullPath, "utf8"), { filename: fullPath });
    process.stdout.write("PASS " + file + "\n");
  } catch (error) {
    failed = true;
    process.stderr.write("FAIL " + file + ": " + error.message + "\n");
  }
}

if (failed) process.exit(1);
process.stdout.write("Validated " + files.length + " EJS templates.\n");
