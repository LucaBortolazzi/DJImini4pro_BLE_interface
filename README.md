# DJI Mini 4 Pro BLE Authentication Vulnerability — Reproduction

Project for the Cyber-Physical Systems and IoT Security course.
Reproduces CVE-2026-77812 and CVE-2026-78306 on real hardware (DJI Mini 4 Pro),
rebuilding the DUML protocol and BLE communication

## Scripts

- `duml_codec.py`: CRC8/CRC16 checksums and DUML packet build/parse functions.
- `find_char.py`: scans for the drone over BLE and finds the right GATT characteristic.
- `commands.py`: sends safe, read-only GET commands and logs request/response pairs.
- `auth_commands.py`: sends a forged APP_IDENTIFY with a trusted UUID, then reads the
  Wi-Fi credentials (SSID/PSK/MAC) that are normally gated behind authentication.
- `duml_parserWS.py`: offline parser that extracts SSID/PSK/UUID from a captured pcap file.

## Note

This code was tested only against the author's own hardware, for
educational purposes as part of a university course.

## References

- CVE-2026-77812: https://github.com/Wh02m1/CVE-2026-77812
- CVE-2026-78306: https://github.com/Wh02m1/CVE-2026-78306
- dji-firmware-tools: https://github.com/o-gs/dji-firmware-tools