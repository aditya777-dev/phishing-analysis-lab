rule SuspiciousURL {
    strings:
        $a = "http://" nocase
        $b = "https://" nocase
        $c = /[a-z0-9\-]{3,}\.(xyz|top|click|loan|gq|cf|tk)\// nocase
    condition:
        ($a or $b) and $c
}

rule PowerShellDownloader {
    strings:
        $a = "Invoke-WebRequest" nocase
        $b = "DownloadFile" nocase
        $c = "IEX" nocase
        $d = "powershell" nocase
    condition:
        $d and any of ($a, $b, $c)
}

rule SuspiciousMacro {
    strings:
        $a = "AutoOpen" nocase
        $b = "Shell(" nocase
        $c = "CreateObject" nocase
    condition:
        2 of them
}

