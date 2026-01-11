// MutexMap Default YARA Rules
// Detection signatures for common malware-associated mutexes and semaphores
// 
// NOTE: These rules are designed to minimize false positives while catching
// known malware IOCs. The Generic_Suspicious_Patterns rule has been removed
// to avoid excessive noise from legitimate applications.

rule WannaCry_Ransomware {
    meta:
        description = "WannaCry ransomware mutex"
        severity = "critical"
        reference = "https://www.microsoft.com/security/blog/2017/05/12/wannacrypt-ransomware-worm-targets-out-of-date-systems/"
    strings:
        $mutex1 = "MsWinZonesCacheCounterMutexA" nocase
        $mutex2 = "MsWinZonesCacheCounterMutexA0" nocase
        $mutex3 = "Global\\MsWinZonesCacheCounterMutexA" nocase
    condition:
        any of them
}

rule Petya_NotPetya_Ransomware {
    meta:
        description = "Petya/NotPetya ransomware indicators"
        severity = "critical"
    strings:
        $mutex1 = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" nocase
        $mutex2 = "Global\\{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" nocase
    condition:
        any of them
}

rule XtremeRAT_Generic {
    meta:
        description = "XtremeRAT Remote Access Trojan"
        severity = "critical"
    strings:
        $mutex1 = "XtremeRAT" nocase
        $mutex2 = "Xtreme-Server" nocase
        $mutex3 = "XTREMEUPDATE" nocase
        $mutex4 = "XtremeKeylogger" nocase
    condition:
        any of them
}

rule DarkComet_RAT {
    meta:
        description = "DarkComet Remote Access Trojan"
        severity = "critical"
    strings:
        $mutex1 = "DC_MUTEX" nocase
        $mutex2 = "DarkComet" nocase
        $mutex3 = "DCPERSFWBP" nocase
        $mutex4 = "DC_PROCESS_MUTEX" nocase
    condition:
        any of them
}

rule NjRAT_Bladabindi {
    meta:
        description = "njRAT/Bladabindi Remote Access Trojan"
        severity = "critical"
    strings:
        $mutex1 = "njRAT" nocase
        $mutex2 = "Bladabindi" nocase
        $mutex3 = "njq8" nocase
        $mutex4 = "njvirus" nocase
    condition:
        any of them
}

rule Emotet_Trojan {
    meta:
        description = "Emotet banking trojan"
        severity = "critical"
    strings:
        // More specific patterns to avoid false positives
        $mutex1 = "PEMFC8" nocase
        $mutex2 = "PEMSEC" nocase
        $mutex3 = "PEMSecc" nocase
    condition:
        any of them
}

rule Remcos_RAT {
    meta:
        description = "Remcos Remote Access Trojan"
        severity = "critical"
    strings:
        $mutex1 = "Remcos" nocase
        $mutex2 = "Global\\Remcos" nocase
        $mutex3 = "Remcos_Mutex" nocase
    condition:
        any of them
}

rule AsyncRAT_Generic {
    meta:
        description = "AsyncRAT Remote Access Trojan"
        severity = "critical"
    strings:
        $mutex1 = "AsyncMutex" nocase
        $mutex2 = "AsyncRAT" nocase
        $mutex3 = "AsyncClient" nocase
    condition:
        any of them
}

rule Cobalt_Strike {
    meta:
        description = "Cobalt Strike beacon indicators"
        severity = "critical"
    strings:
        // More specific patterns
        $mutex1 = "MSSE-1234-server" nocase
        $mutex2 = "msagent_fedac5" nocase
    condition:
        any of them
}

rule Cryptocurrency_Miner {
    meta:
        description = "Cryptocurrency miner indicators"
        severity = "critical"
    strings:
        $miner1 = "xmrig" nocase
        $miner2 = "minergate" nocase
        $miner3 = "cpuminer" nocase
        $miner4 = "nicehash" nocase
        $miner5 = "cryptonight" nocase
        $miner6 = "stratum+tcp" nocase
    condition:
        any of them
}

rule AgentTesla_Stealer {
    meta:
        description = "Agent Tesla information stealer"
        severity = "critical"
    strings:
        // Specific AgentTesla patterns, excluding Windows Accessibility
        $at1 = "AgentTesla" nocase
        $at2 = "AgenT_" nocase
        $at3 = "AgentT3sla" nocase
        
        // Known false positives to exclude
        $fp_accessibility = "AccessibilitySoundAgent" nocase
        $fp_update = "WindowsUpdateAgent" nocase
        $fp_backup = "BackupAgent" nocase
    condition:
        ($at1 or $at2 or $at3) and not ($fp_accessibility or $fp_update or $fp_backup)
}

rule FormBook_Stealer {
    meta:
        description = "FormBook information stealer"
        severity = "critical"
    strings:
        $mutex1 = "FormBook" nocase
        $mutex2 = "XLoader" nocase
        $mutex3 = "Formgrabber" nocase
    condition:
        any of them
}

rule Qakbot_Banking_Trojan {
    meta:
        description = "Qakbot/QBot banking trojan"
        severity = "critical"
    strings:
        $mutex1 = "qbot" nocase
        $mutex2 = "qakbot" nocase
        $mutex3 = "pinkslip" nocase
        $mutex4 = "qbot_mutex" nocase
    condition:
        any of them
}

rule TrickBot_Trojan {
    meta:
        description = "TrickBot modular trojan"
        severity = "critical"
    strings:
        $mutex1 = "TrickBot" nocase
        $mutex2 = "TrickLoader" nocase
        $mutex3 = "trick_mutex" nocase
    condition:
        any of them
}

rule Raccoon_Stealer {
    meta:
        description = "Raccoon Stealer malware"
        severity = "critical"
    strings:
        $mutex1 = "Raccoon" nocase
        $mutex2 = "RaccoonStealer" nocase
    condition:
        any of them
}

rule RedLine_Stealer {
    meta:
        description = "RedLine Stealer malware"
        severity = "critical"
    strings:
        $mutex1 = "RedLine" nocase
        $mutex2 = "RedLineStealer" nocase
    condition:
        any of them
}

rule PlugX_RAT {
    meta:
        description = "PlugX Remote Access Trojan"
        severity = "critical"
    strings:
        $mutex1 = "PlugX" nocase
        $mutex2 = "Global\\PlugX" nocase
    condition:
        any of them
}

rule Gh0st_RAT {
    meta:
        description = "Gh0st Remote Access Trojan"
        severity = "critical"
    strings:
        $mutex1 = "Gh0st" nocase
        $mutex2 = "Ghost_" nocase
        $mutex3 = "GH0ST" nocase
    condition:
        any of them
}

rule PoisonIvy_RAT {
    meta:
        description = "Poison Ivy Remote Access Trojan"
        severity = "critical"
    strings:
        $mutex1 = "PoisonIvy" nocase
        $mutex2 = "Poison_Ivy" nocase
        $mutex3 = ")!VoqA.I4" // Known hardcoded mutex
    condition:
        any of them
}

rule LokiBot_Stealer {
    meta:
        description = "LokiBot information stealer"
        severity = "critical"
    strings:
        $mutex1 = "LokiBot" nocase
        $mutex2 = "Loki_" nocase
    condition:
        any of them
}
