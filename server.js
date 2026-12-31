require("dotenv").config();
const app = require("./src/app");
const { initDatabase } = require("./src/db");

const port = process.env.PORT || 3000;

(async () => {
  try {
    await initDatabase();
    app.listen(port, () => console.log(`JOROB system listening on port ${port}`));
  } catch (error) {
    console.error("Application startup failed:", error);
    process.exit(1);
  }
})();