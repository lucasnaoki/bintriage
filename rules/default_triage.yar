/*
 * Default Static Binary Triage YARA Ruleset
 * Compatible with both native yara-python and bintriage's built-in Python YARA engine.
 */

rule Packer_UPX_Signature : packer upx
{
    meta:
        description = "Detects UPX packer magic header or section names"
        severity = "MEDIUM"
        author = "bintriage"
    strings:
        $upx_magic = "UPX!" ascii
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and any of them
}

rule PE_Process_Injection_APIs : pe injection
{
    meta:
        description = "Windows PE imports classic remote process injection API triplet"
        severity = "CRITICAL"
        mitre = "T1055"
        author = "bintriage"
    strings:
        $a1 = "VirtualAllocEx" ascii wide
        $a2 = "WriteProcessMemory" ascii wide
        $a3 = "CreateRemoteThread" ascii wide
        $a4 = "NtUnmapViewOfSection" ascii wide
        $a5 = "QueueUserAPC" ascii wide
    condition:
        uint16(0) == 0x5A4D and 2 of ($a*)
}

rule PE_AntiDebug_Checks : pe evasive
{
    meta:
        description = "Windows PE contains anti-debugging API references"
        severity = "HIGH"
        mitre = "T1622"
        author = "bintriage"
    strings:
        $d1 = "IsDebuggerPresent" ascii
        $d2 = "CheckRemoteDebuggerPresent" ascii
        $d3 = "NtQueryInformationProcess" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of ($d*)
}

rule Suspicious_PowerShell_Loader : loader powershell
{
    meta:
        description = "Embedded obfuscated or hidden PowerShell execution command"
        severity = "HIGH"
        mitre = "T1059.001"
        author = "bintriage"
    strings:
        $ps = "powershell" ascii wide nocase
        $f1 = "-enc" ascii wide nocase
        $f2 = "-encodedcommand" ascii wide nocase
        $f3 = "-w hidden" ascii wide nocase
        $f4 = "DownloadString" ascii wide nocase
    condition:
        $ps and any of ($f*)
}

rule ELF_Reverse_Shell_Indicators : elf network shell
{
    meta:
        description = "Linux ELF binary references shell execution combined with raw network or /dev/tcp indicators"
        severity = "HIGH"
        mitre = "T1059.004"
        author = "bintriage"
    strings:
        $s1 = "/bin/sh" ascii
        $s2 = "/bin/bash" ascii
        $n1 = "/dev/tcp/" ascii
        $n2 = "socket" ascii fullword
        $n3 = "connect" ascii fullword
        $n4 = "dup2" ascii fullword
    condition:
        uint32(0) == 0x464C457F and any of ($s*) and ( $n1 or ( $n2 and $n3 and $n4 ) )
}

rule ELF_Fileless_Memfd_Execution : elf fileless
{
    meta:
        description = "Linux ELF references memfd_create for in-memory fileless execution"
        severity = "CRITICAL"
        mitre = "T1620"
        author = "bintriage"
    strings:
        $m1 = "memfd_create" ascii
        $m2 = "/proc/self/fd/" ascii
    condition:
        uint32(0) == 0x464C457F and any of them
}

rule Ransomware_ShadowCopy_Deletion : ransomware
{
    meta:
        description = "References volume shadow copy deletion commands typical of ransomware"
        severity = "CRITICAL"
        mitre = "T1490"
        author = "bintriage"
    strings:
        $v1 = "vssadmin delete shadows" ascii wide nocase
        $v2 = "wmic shadowcopy delete" ascii wide nocase
        $v3 = "bcdedit /set {default} recoveryenabled no" ascii wide nocase
    condition:
        any of them
}
