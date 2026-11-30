"""Suspicious Windows PE and Linux ELF API import analysis."""

from __future__ import annotations

from typing import Dict, List, Tuple

from .models import ImportEntry, SuspiciousImportFinding

# Mapping: lowercase function name -> (category, severity, MITRE ATT&CK, description)
SUSPICIOUS_APIS: Dict[str, Tuple[str, str, str, str]] = {
    # Process Injection & Memory Manipulation (Windows)
    "virtualallocex": ("Process Injection", "CRITICAL", "T1055", "Allocates memory in a remote process address space."),
    "writeprocessmemory": ("Process Injection", "CRITICAL", "T1055", "Writes payload bytes into a remote process memory region."),
    "createremotethread": ("Process Injection", "CRITICAL", "T1055.001", "Starts execution thread inside another process."),
    "createremotethreadex": ("Process Injection", "CRITICAL", "T1055.001", "Starts extended remote thread in another process."),
    "ntunmapviewofsection": ("Process Hollowing", "CRITICAL", "T1055.012", "Unmaps target image section during process hollowing."),
    "zwunmapviewofsection": ("Process Hollowing", "CRITICAL", "T1055.012", "Native unmap call used in process hollowing."),
    "queueuserapc": ("Process Injection", "HIGH", "T1055.004", "Queues an asynchronous procedure call to inject code."),
    "setthreadcontext": ("Process Injection", "HIGH", "T1055.003", "Modifies thread registers/EIP/RIP to hijack execution."),
    "resumethread": ("Process Injection", "MEDIUM", "T1055", "Resumes suspended process/thread after hollowing or injection."),
    "virtualprotect": ("Memory Manipulation", "HIGH", "T1027", "Changes memory page protections (e.g., to RWX for shellcode)."),
    "virtualprotectex": ("Memory Manipulation", "HIGH", "T1055", "Modifies memory page permissions in a remote process."),
    "virtualalloc": ("Memory Manipulation", "MEDIUM", "T1027", "Allocates virtual memory, commonly used by unpackers/shellcode loaders."),
    "openprocess": ("Process Access", "MEDIUM", "T1055", "Opens handle to another process for inspection or injection."),
    "rtlmovememory": ("Memory Manipulation", "LOW", "T1027", "Copies shellcode or unpacked payload buffers in memory."),
    # Process Injection & Memory Manipulation (Linux/POSIX)
    "ptrace": ("Process Injection / Anti-Debug", "HIGH", "T1055.008", "Attaches to or traces another process; also used for anti-debugging."),
    "process_vm_writev": ("Process Injection", "CRITICAL", "T1055", "Directly writes into another Linux process's address space."),
    "memfd_create": ("Fileless Execution", "CRITICAL", "T1620", "Creates anonymous in-memory file for fileless ELF execution."),
    "mprotect": ("Memory Manipulation", "MEDIUM", "T1027", "Modifies memory protection flags (e.g., enabling execution on heap/stack)."),
    # Anti-Debugging & Anti-Analysis
    "isdebuggerpresent": ("Anti-Debugging", "HIGH", "T1622", "Checks PEB BeingDebugged flag to evade analysis."),
    "checkremotedebuggerpresent": ("Anti-Debugging", "HIGH", "T1622", "Detects attached user-mode debugger."),
    "ntqueryinformationprocess": ("Anti-Debugging", "HIGH", "T1622", "Queries ProcessDebugPort/DebugObjectHandle to detect debuggers."),
    "outputdebugstringa": ("Anti-Debugging", "LOW", "T1622", "Can be used as a classic debugger presence check."),
    "outputdebugstringw": ("Anti-Debugging", "LOW", "T1622", "Can be used as a classic debugger presence check."),
    # Execution & Command Shell
    "winexec": ("Execution", "HIGH", "T1106", "Executes an arbitrary Windows command or binary."),
    "shellexecutea": ("Execution", "HIGH", "T1106", "Launches external programs, scripts, or URLs via Windows Shell."),
    "shellexecutew": ("Execution", "HIGH", "T1106", "Launches external programs, scripts, or URLs via Windows Shell."),
    "shellexecuteexa": ("Execution", "HIGH", "T1106", "Executes external process with extended options (e.g., UAC elevation)."),
    "createprocessa": ("Execution", "MEDIUM", "T1106", "Spawns a new Windows process."),
    "createprocessw": ("Execution", "MEDIUM", "T1106", "Spawns a new Windows process."),
    "loadlibrarya": ("Dynamic Loading", "MEDIUM", "T1106", "Dynamically loads DLLs at runtime to resolve hidden APIs."),
    "loadlibraryw": ("Dynamic Loading", "MEDIUM", "T1106", "Dynamically loads DLLs at runtime to resolve hidden APIs."),
    "getprocaddress": ("Dynamic Loading", "MEDIUM", "T1027.007", "Resolves API addresses dynamically to conceal imports."),
    "system": ("Execution", "HIGH", "T1059.004", "Executes shell command via /bin/sh or cmd.exe."),
    "execve": ("Execution", "HIGH", "T1059.004", "Replaces current process image with a new executable."),
    "popen": ("Execution", "MEDIUM", "T1059.004", "Spawns shell command and opens pipe to capture output."),
    "dlopen": ("Dynamic Loading", "MEDIUM", "T1129", "Dynamically loads shared object (.so) at runtime."),
    # Network / C2 / Downloaders
    "urldownloadtofilea": ("Network / Downloader", "CRITICAL", "T1105", "Downloads remote payload directly from URL to disk."),
    "urldownloadtofilew": ("Network / Downloader", "CRITICAL", "T1105", "Downloads remote payload directly from URL to disk."),
    "internetopena": ("Network / C2", "HIGH", "T1071.001", "Initializes WinINet HTTP/FTP session for C2 or staging."),
    "internetopenw": ("Network / C2", "HIGH", "T1071.001", "Initializes WinINet HTTP/FTP session for C2 or staging."),
    "internetopenurla": ("Network / C2", "HIGH", "T1071.001", "Opens direct connection to a remote URL."),
    "internetopenurlw": ("Network / C2", "HIGH", "T1071.001", "Opens direct connection to a remote URL."),
    "httpsendrequesta": ("Network / C2", "HIGH", "T1071.001", "Sends HTTP request to remote C2 server."),
    "httpsendrequestw": ("Network / C2", "HIGH", "T1071.001", "Sends HTTP request to remote C2 server."),
    "winhttpopen": ("Network / C2", "HIGH", "T1071.001", "Initializes WinHTTP client session."),
    "wsastartup": ("Network / Socket", "MEDIUM", "T1095", "Initializes Windows Sockets API for raw network comms."),
    "wsasocketa": ("Network / Socket", "HIGH", "T1095", "Creates Winsock socket (commonly paired with reverse shells)."),
    "connect": ("Network / Socket", "MEDIUM", "T1095", "Establishes outbound network connection to remote host."),
    "socket": ("Network / Socket", "LOW", "T1095", "Creates network socket endpoint."),
    # Persistence / Registry / Services
    "regsetvalueexa": ("Persistence", "HIGH", "T1547.001", "Writes Windows Registry value (often Run keys for persistence)."),
    "regsetvalueexw": ("Persistence", "HIGH", "T1547.001", "Writes Windows Registry value (often Run keys for persistence)."),
    "regcreatekeyexa": ("Persistence", "MEDIUM", "T1112", "Creates or opens Windows Registry key."),
    "createservicea": ("Persistence", "CRITICAL", "T1543.003", "Installs a new Windows service for persistent execution."),
    "createservicew": ("Persistence", "CRITICAL", "T1543.003", "Installs a new Windows service for persistent execution."),
    "openscmanagera": ("Persistence", "HIGH", "T1543.003", "Opens Service Control Manager to create/modify services."),
    "openscmanagerw": ("Persistence", "HIGH", "T1543.003", "Opens Service Control Manager to create/modify services."),
    # Privilege Escalation & Credentials
    "adjusttokenprivileges": ("Privilege Escalation", "HIGH", "T1134", "Enables privileges (e.g., SeDebugPrivilege) on access token."),
    "openprocesstoken": ("Privilege Escalation", "MEDIUM", "T1134", "Opens process access token for privilege inspection/escalation."),
    "cryptunprotectdata": ("Credential Access", "CRITICAL", "T1555", "Decrypts DPAPI-protected browser credentials or secrets."),
    "setuid": ("Privilege Escalation", "MEDIUM", "T1548", "Changes effective user ID (commonly used in setuid root escalation)."),
    # Keylogging & Surveillance
    "setwindowshookexa": ("Keylogging / Hooking", "CRITICAL", "T1056.001", "Installs keyboard/mouse hook to capture keystrokes."),
    "setwindowshookexw": ("Keylogging / Hooking", "CRITICAL", "T1056.001", "Installs keyboard/mouse hook to capture keystrokes."),
    "getasynckeystate": ("Keylogging / Hooking", "HIGH", "T1056.001", "Polls keyboard state directly for keylogging."),
    "getforegroundwindow": ("Collection", "LOW", "T1056.001", "Retrieves active window title (often paired with keyloggers)."),
    "bitblt": ("Screen Capture", "MEDIUM", "T1113", "Captures screen pixel buffers for screenshots."),
    # Cryptography / Ransomware Indicators
    "cryptencrypt": ("Cryptography", "HIGH", "T1486", "Encrypts data via Windows CryptoAPI (ransomware/C2 obfuscation)."),
    "bcryptencrypt": ("Cryptography", "HIGH", "T1486", "Encrypts data via Windows CNG API."),
    "cryptacquirecontexta": ("Cryptography", "MEDIUM", "T1486", "Acquires cryptographic service provider handle."),
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def analyze_imports(imports: List[ImportEntry]) -> List[SuspiciousImportFinding]:
    """Match imported APIs against suspicious capability signatures."""
    findings: List[SuspiciousImportFinding] = []
    seen = set()

    for entry in imports:
        for func in entry.functions:
            # Strip ELF symbol versioning like 'system@GLIBC_2.2.5'
            base_name = func.split("@", 1)[0].strip()
            key = base_name.lower()
            if key in SUSPICIOUS_APIS and (entry.library, base_name) not in seen:
                seen.add((entry.library, base_name))
                category, severity, mitre, desc = SUSPICIOUS_APIS[key]
                findings.append(
                    SuspiciousImportFinding(
                        library=entry.library,
                        function=base_name,
                        category=category,
                        severity=severity,
                        mitre_technique=mitre,
                        description=desc,
                    )
                )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.category, f.function))
    return findings
