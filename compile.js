import fs from "fs";
import solc from "solc";

const sourceCode = fs.readFileSync("./contracts/ZkpulseAudit.sol", "utf8");

const input = {
  language: "Solidity",
  sources: {
    "ZkpulseAudit.sol": {
      content: sourceCode,
    },
  },
  settings: {
    evmVersion: "paris",
    outputSelection: {
      "*": {
        "*": ["abi", "evm.bytecode"],
      },
    },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));

if(output.errors && output.errors.filter(e => e.severity === 'error').length > 0) {
    console.error(output.errors);
} else {
    fs.mkdirSync('./artifacts', { recursive: true });
    // Save to artifacts
    const contract = output.contracts["ZkpulseAudit.sol"]["ZkpulseAudit"];
    const artifact = {
        abi: contract.abi,
        bytecode: contract.evm.bytecode.object
    };
    fs.writeFileSync('./artifacts/ZkpulseAudit.json', JSON.stringify(artifact, null, 2));
    console.log("Compilation Successful, generated ./artifacts/ZkpulseAudit.json!");
}
