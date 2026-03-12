npm install --no-save ganache ethers
Start-Process -NoNewWindow -FilePath "npx" -ArgumentList "ganache", "--port", "8545", "--wallet.mnemonic", "`"test test test test test test test test test test test junk`""
Start-Sleep -Seconds 5
node deploy.js
