/*
   Safety Checker - YARA rules
   ---------------------------
   Every rule carries plain-language metadata that is shown to the user:
     severity    : danger | warning | notice | info
     title       : short headline
     explanation : one or two sentences a non-technical person can understand
   Add your own .yar files to this folder; they are loaded automatically.
*/

rule EICAR_Test_File
{
    meta:
        severity = "danger"
        title = "Antivirus test file (EICAR)"
        explanation = "This is the standard harmless file used to test antivirus programs. It is not a real virus, but every antivirus treats it as one - so Safety Checker does too."
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule PowerShell_Download_And_Run
{
    meta:
        severity = "danger"
        title = "Hidden commands that download and run a program"
        explanation = "This file contains PowerShell commands that download something from the internet and run it. This is how many viruses install themselves."
    strings:
        $ps1 = "powershell" nocase
        $ps2 = "pwsh" nocase
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $dl3 = "Invoke-WebRequest" nocase
        $dl4 = "Net.WebClient" nocase
        $dl5 = "Start-BitsTransfer" nocase
        $dl6 = "Invoke-RestMethod" nocase
        $run1 = "Invoke-Expression" nocase
        $run2 = /\bIEX\b/ nocase
        $run3 = "Start-Process" nocase
    condition:
        (any of ($dl*) and any of ($run*)) or (any of ($ps*) and any of ($dl*))
}

rule PowerShell_Encoded_Command
{
    meta:
        severity = "danger"
        title = "Disguised PowerShell command"
        explanation = "This file contains a PowerShell command written in a scrambled (encoded) form so that people and antivirus programs cannot read it. Legitimate files almost never do this."
    strings:
        $enc = /(powershell|pwsh)(\.exe)?[^\n]{0,80}\s-(e|ec|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase
    condition:
        $enc
}

rule Windows_System_Tool_Abuse
{
    meta:
        severity = "danger"
        title = "Misuses Windows tools to download something"
        explanation = "This file uses built-in Windows tools (such as mshta, certutil or regsvr32) to fetch something from the internet - a well-known virus technique."
    strings:
        $a = /mshta(\.exe)?\s+["']?(https?|vbscript|javascript):/ nocase
        $b = /certutil(\.exe)?\s+[^\n]{0,40}-urlcache/ nocase
        $c = /regsvr32(\.exe)?\s+[^\n]{0,60}\/i:https?:/ nocase
        $d = /bitsadmin(\.exe)?\s+[^\n]{0,40}\/transfer/ nocase
        $e = /rundll32(\.exe)?\s+[^\n]{0,40}javascript:/ nocase
        $f = /msiexec(\.exe)?\s+[^\n]{0,20}\/[iq][^\n]{0,20}https?:/ nocase
    condition:
        any of them
}

rule Script_Downloads_And_Runs
{
    meta:
        severity = "danger"
        title = "Commands that download and run a script"
        explanation = "This file contains commands that download a script from the internet and run it immediately (common in Mac and Linux scams)."
    strings:
        $a = /curl\s+[^|\n]{1,300}\|\s*(sudo\s+)?(ba|z)?sh\b/ nocase
        $b = /wget\s+[^|\n]{1,300}\|\s*(sudo\s+)?(ba|z)?sh\b/ nocase
        $c = "bash -i >& /dev/tcp/" nocase
        $d = /\bnc(at)?\s+(-\w+\s+)*-e\s+\/bin\/(ba|z)?sh/ nocase
        $e = /osascript\s+-e\s+[^\n]{0,200}do shell script/ nocase
        $f = /echo\s+["']?[A-Za-z0-9+\/=]{60,}["']?\s*\|\s*base64\s+(-d|--decode)\s*\|\s*(ba|z)?sh/ nocase
    condition:
        any of them
}

rule Windows_Script_Dropper
{
    meta:
        severity = "danger"
        title = "A script that runs programs on your computer"
        explanation = "This file contains Windows script code that starts programs or downloads files. Scripts like this are a common way to deliver viruses by email."
    strings:
        $obj1 = "WScript.Shell" nocase
        $obj2 = "Shell.Application" nocase
        $obj3 = "ActiveXObject" nocase
        $obj4 = "Scripting.FileSystemObject" nocase
        $act1 = ".Run(" nocase
        $act2 = ".Exec(" nocase
        $act3 = "ShellExecute" nocase
        $net1 = "MSXML2.XMLHTTP" nocase
        $net2 = "WinHttp.WinHttpRequest" nocase
        $net3 = "ADODB.Stream" nocase
    condition:
        any of ($obj*) and (any of ($act*) or any of ($net*))
}

rule HTML_Application
{
    meta:
        severity = "danger"
        title = "An HTML program (HTA)"
        explanation = "This file is an HTML application, which runs with full access to your computer. They are almost only used for attacks."
    strings:
        $hta = "<hta:application" nocase
    condition:
        $hta
}

rule Office_DDE_Command
{
    meta:
        severity = "danger"
        title = "A document field that runs commands (DDE)"
        explanation = "This file contains a hidden field that can start programs when the document is opened."
    strings:
        $a = "DDEAUTO" nocase
        $b = /\bDDE\s+"?c:\\\\(windows|programdata)/ nocase
    condition:
        any of them
}

rule Website_Backdoor
{
    meta:
        severity = "danger"
        title = "Website backdoor (web shell)"
        explanation = "This file contains code that lets a criminal remotely control a web server."
    strings:
        $a = /eval\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(/ nocase
        $b = /(system|shell_exec|passthru|exec|popen)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $c = /assert\s*\(\s*\$_(GET|POST|REQUEST)/ nocase
    condition:
        any of them
}

rule Crypto_Recovery_Phrase_Request
{
    meta:
        severity = "warning"
        title = "It asks for your crypto wallet's secret words"
        explanation = "This file talks about a wallet \"recovery phrase\" or \"seed phrase\". Anyone who gets these words can empty the wallet. Never type or send them to anyone."
    strings:
        $a = "seed phrase" nocase
        $b = "recovery phrase" nocase
        $c = "secret phrase" nocase
        $d = "phrase de r\xc3\xa9cup\xc3\xa9ration" nocase
        $e = "phrase secr\xc3\xa8te" nocase
        $f = "12-word" nocase
        $g = "24-word" nocase
        $w1 = "wallet" nocase
        $w2 = "portefeuille" nocase
        $w3 = "metamask" nocase
        $w4 = "ledger" nocase
        $w5 = "trust wallet" nocase
    condition:
        any of ($a, $b, $c, $d, $e, $f, $g) and any of ($w*)
}

rule Ransom_Note
{
    meta:
        severity = "warning"
        title = "This looks like a ransom message"
        explanation = "This text claims your files were locked or stolen and asks for payment. Reading it does no harm, but your computer may be infected: do not pay, disconnect it from the internet and ask a professional for help."
    strings:
        $a = "your files have been encrypted" nocase
        $b = "all your files are encrypted" nocase
        $c = "vos fichiers ont \xc3\xa9t\xc3\xa9 chiffr\xc3\xa9s" nocase
        $d = "vos fichiers ont \xc3\xa9t\xc3\xa9 crypt\xc3\xa9s" nocase
        $e = "decryption key" nocase
        $f = "cl\xc3\xa9 de d\xc3\xa9chiffrement" nocase
        $pay1 = "bitcoin" nocase
        $pay2 = "BTC" fullword
        $pay3 = ".onion" nocase
        $pay4 = "monero" nocase
    condition:
        any of ($a, $b, $c, $d, $e, $f) and any of ($pay*)
}
