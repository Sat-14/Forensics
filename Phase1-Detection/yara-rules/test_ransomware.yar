rule Test_Ransomware_Simulator
{
    meta:
        description = "Detects test ransomware simulator for ZIWIZ testing"
        author = "ZIWIZ Forensics"
        date = "2024-11-15"
        severity = "high"
        category = "ransomware"

    strings:
        $ransom_note = "YOUR FILES HAVE BEEN ENCRYPTED" nocase
        $bitcoin = "Bitcoin Address:" nocase
        $c2_class = "class FakeRansomware" nocase
        $encrypt_func = "def encrypt_files" nocase
        $persistence = "create_persistence" nocase
        $c2_connect = "connect_to_c2" nocase
        $exfiltrate = "exfiltrate_data" nocase

    condition:
        3 of them
}

rule Test_Keylogger_Simulator
{
    meta:
        description = "Detects test keylogger simulator"
        author = "ZIWIZ Forensics"
        date = "2024-11-15"
        severity = "high"
        category = "keylogger"

    strings:
        $keylog_class = "class FakeKeylogger" nocase
        $start_logging = "start_logging" nocase
        $send_logs = "send_logs_to_c2" nocase
        $log_file = "keylog" nocase

    condition:
        3 of them
}

rule Test_Credential_Stealer_Simulator
{
    meta:
        description = "Detects test credential stealer simulator"
        author = "ZIWIZ Forensics"
        date = "2024-11-15"
        severity = "critical"
        category = "credential_theft"

    strings:
        $stealer_class = "class FakeCredentialStealer" nocase
        $browser_passwords = "steal_browser_passwords" nocase
        $wallet_theft = "steal_wallet_data" nocase
        $cryptocurrency = "cryptocurrency" nocase

    condition:
        3 of them
}

rule Suspicious_C2_Communication
{
    meta:
        description = "Detects C2 communication patterns"
        author = "ZIWIZ Forensics"
        severity = "high"

    strings:
        $c2_server = /c2_server\s*=\s*["'][\d\.]+["']/
        $c2_port = /c2_port\s*=\s*\d{4,5}/
        $socket_import = "import socket"

    condition:
        2 of them
}
