"""
Send read-only GET commands to the drone over BLE.
Connects to the drone, sends a fixed set of GET commands
and logs each request/response pair to JSON.
"""


import asyncio
import json
from datetime import datetime, timezone
from bleak import BleakClient

from duml_codec import build_duml, parse_duml

ADDRESS = "58:B8:58:62:1F:11"
CHAR_UUID = "0000fff4-0000-1000-8000-00805f9b34fb"  # found with find_char

# READ-only commands to try
# cmdId and cmdSet bytes form dji-firmware-tools/comm_dissector/wireshark/dji-dumlv1-proto.lua
# also tested on DJI mini 4Pro (wireshark)
# Last 3 should give "not Authorized" 
COMMANDS = [
    ("GET Version",       0x00, 0x01),
    ("GET Country Code",  0x07, 0x19),
    ("GET Channel",       0x07, 0x2c),
    ("GET Band",          0x07, 0x44),
    ("GET WiFi/BT status", 0x07, 0x52),
    ("GET RSSI",          0x07, 0x0a),
    ("GET SSID",          0x07, 0x07),
    ("GET PSK",           0x07, 0x0e),
    ("GET MAC",           0x07, 0x0c),
]

# possible status I can receive
STATUS = {
    0x00: "SUCCESS",
    0xE3: "format error",
    0xE4: "not authorized",
    0xDA: "error (auth)",
}


log = []    # timeStamp, dir, cmd, hex, answer for log file 


def time():
    return datetime.now(timezone.utc).isoformat()


# build GET command, register to notifications, send command
async def send_command(client, name , cmd_set, cmd_id, seq, timeout=3):
    frame = build_duml(cmd_set, cmd_id, seq=seq)
    answr = asyncio.Future()

    def on_notify(sender, data):
        parsed = parse_duml(bytes(data))
        if not parsed.get("ok"):
            return
        if parsed["cmd_set"] == cmd_set and parsed["cmd_id"] == cmd_id and parsed["seq"] == seq and not answr.done():
            answr.set_result(parsed)

    # register to notifications        
    await client.start_notify(CHAR_UUID, on_notify)

    log.append({"ts": time(), "dir": "tx", "name": name,
                "cmd_set": hex(cmd_set), "cmd_id": hex(cmd_id), "hex": frame.hex()})

    # send packet
    await client.write_gatt_char(CHAR_UUID, frame, response=False)

    # Wait for an answer
    try:
        parsed = await asyncio.wait_for(answr, timeout=timeout)
        status = parsed["status"]
        meaning = STATUS.get(status, "unknown status")
        log.append({"ts": time(), "dir": "rx", "name": name, "parsed": {
            k: (v.hex() if isinstance(v, bytes) else v) for k, v in parsed.items()
        }}) 
        status_str = hex(parsed['status']) if parsed['status'] is not None else "None"
        print(f"[{name:<18}]  status={status_str:<4} {meaning:<16} payload={parsed['payload']}")
        return parsed
    
    except asyncio.TimeoutError:
        log.append({"ts": time(), "dir": "rx", "name": name, "parsed": None, "error": "timeout"})
        print(f"[{name}] NO ANSWER WITHIN {timeout}s")
        return None
    finally:
        await client.stop_notify(CHAR_UUID)


async def main():
    seq = 1
    results = {}

    async with BleakClient(ADDRESS) as client:

        # GET commands
        print("\n------- Commands -------")
        for name, cmd_set, cmd_id in COMMANDS:
            parsed = await send_command(client, name, cmd_set, cmd_id, seq)
            results[name] = parsed
            seq += 1
            await asyncio.sleep(1)

    # save log in json file
    with open("log.json", "w") as f:
        json.dump(log, f, indent=2)


if __name__ == "__main__":
    asyncio.run(main())