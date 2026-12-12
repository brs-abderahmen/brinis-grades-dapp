# Starts the 5 nodes of the grades DApp, each one in its own console window (one actor per node / port).
# Usage:  .\start_network.ps1            (all nodes)
#         .\start_network.ps1 registrar  (restart one node)
param([string[]]$Actors = @("teacher", "sami", "abderahmen", "registrar", "dean"))
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$py = if (Test-Path "$here\..\..\.venv\Scripts\python.exe") { "$here\..\..\.venv\Scripts\python.exe" } else { "python" }
& $py "$here\setup_keys.py"
$ports = @{ teacher = 5001; sami = 5002; abderahmen = 5003; registrar = 5004; dean = 5005 }
foreach ($a in $Actors) {
    $title = "node $a - port $($ports[$a])"
    Start-Process powershell -WorkingDirectory $here -ArgumentList "-NoExit", "-Command",
        "`$host.UI.RawUI.WindowTitle='$title'; & '$py' node.py --actor $a"
}
