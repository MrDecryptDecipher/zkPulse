while ($true) {
    Write-Output 'Building...'
    cargo build -p zkpulse-sentinel --target-dir alternate_target 2>&1 | Out-File -Encoding utf8 sentinel_loop.txt
    if ($?) {
        Write-Output 'Build Success!'
        break
    } else {
        Write-Output 'Build failed due to OS lock, retrying...'
        Start-Sleep -Seconds 2
    }
}
