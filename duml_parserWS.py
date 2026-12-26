"""
parser for DJI BLE pairing packets captured via Wireshark (.pcap).
Given a pcap file of the Bluetooth HCI snoop log taken during phone-drone
pairing, extracts Wifi SSID, PSK and the client UUID exchanged in
cleartext over BLE.
Relies on tshark for pcap parsing
"""


import sys
import os
import shutil
import subprocess
 

#extract from pcap values ATT DUML packets (start with 0x55) 
def get_duml_packets(pcap_path):

    tshark = shutil.which("tshark")
    
    proc = subprocess.run(
        [tshark, "-r", pcap_path, "-Y", "btatt.value", "-T", "fields",
         "-e", "btatt.value", "-E", "separator=|"],
        capture_output=True, text=True,
    )

    if proc.returncode != 0:
        sys.exit("tshark failed:\n" + proc.stderr.strip())
 
    packets = []
    for line in proc.stdout.splitlines():
        for value in line.split(","):
            value = value.strip()
            if not value:
                continue
            try:
                raw = bytes.fromhex(value.replace(":", ""))
            except ValueError:
                continue

            # 0X55: magic byte for DUML
            if len(raw) > 0 and raw[0] == 0x55:            
                packets.append(raw)
    return packets
 

 
# Decoder for cmd_Id (all in cmd_Set 0x07) 
# Each one receive raw payload (from byte 11)

#Format: [status][length][value]
def decode_status_length_value(payload):

    # Only status == 0x00 is a valid response
    status = payload[0]
    if status != 0x00:
        return None
    length = payload[1]
    return payload[2:2 + length].decode(errors="replace")

 
# Format: [length][UUID ascii]
def decode_uuid(payload):
    
    len = payload[0]
    # UUID length is usually 32byte -> 0x20
    if len != 0x20:
        return None
    return payload[1:33].decode(errors="replace")

 
# hex found from dji-firmware-tools repo and confirmed with WS analysis
CMD_ID_TABLE = {
    0x07: ("SSID", decode_status_length_value),
    0x0e: ("PSK", decode_status_length_value),
    0x45: ("UUID", decode_uuid),
}
 
 
def decode_packet(raw):
    cmd_set = raw[9]
    cmd_id = raw[10]
    payload = raw[11:]
 
    # cmd_Set = 0x07 is WiFi comand set
    if cmd_set != 0x07:
        return None, None
 
    entry = CMD_ID_TABLE.get(cmd_id)
    if entry is None:
        return None, None
 
    label, decoder = entry
    try:
        value = decoder(payload)
    except (IndexError, UnicodeDecodeError):
        return None, None
    
    if value is None:
        return None, None
 
    return label, value
 
 
def main():

    if len(sys.argv) != 2:
        sys.exit("Try: python3 duml_parserWS.py btsnoop_hci.pcap")
 
    path = sys.argv[1]
    if not os.path.isfile(path):
        sys.exit(f"file not found: {path}")
 
    packets = get_duml_packets(path)
    print(f"DUML packets found: {len(packets)}\n")
 
    for raw in packets:
        label, value = decode_packet(raw)
        if label:
            print(f"{label}: {value}")


if __name__ == "__main__":
    main()
 
 