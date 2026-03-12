Invoke-WebRequest -Uri "https://github.com/foundry-rs/foundry/releases/download/nightly/foundry_nightly_win32_amd64.zip" -OutFile "foundry.zip"
Expand-Archive -Path "foundry.zip" -DestinationPath "foundry_bin" -Force
Start-Process -NoNewWindow -FilePath ".\foundry_bin\anvil.exe" -ArgumentList "--port", "8545"
Start-Sleep -Seconds 5
node deploy.js
