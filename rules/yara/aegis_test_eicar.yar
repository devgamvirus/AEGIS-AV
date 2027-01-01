rule AEGIS_Test_EICAR_String
{
    meta:
        description = "Detects the standard EICAR anti-malware test string; this is a harmless test indicator, not malware."
        owner = "AEGIS AV starter rules"

    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"

    condition:
        $eicar
}
