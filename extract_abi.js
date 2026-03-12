import fs from "fs";
const data = JSON.parse(fs.readFileSync("./artifacts/ZkpulseAudit.json"));
fs.writeFileSync("./artifacts/ZkpulseAudit.abi.json", JSON.stringify(data.abi));
