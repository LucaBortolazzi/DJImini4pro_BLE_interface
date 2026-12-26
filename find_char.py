"""
locate the drone's DUML read/write characteristic
Scans for the drone over BLE, connects and enumerates GATT characteristics
that support both write and notify. For each candidate, sends a known
GET Version command and checks for a valid DUML response
"""


import asyncio
from bleak import BleakScanner, BleakClient

from duml_codec import build_duml, parse_duml

DRONE_NAME = "DJI-MINI4-Pro"  # form btsnoop_hci.pcap
async def scan_for_drone():
    print("Loading ...\n")
    devices = await BleakScanner.discover(timeout=5)
    for d in devices:
        print(f"  {d.address}  {d.name}")
        if d.name and DRONE_NAME in d.name:
            print(f"-> drone found: {d.name} ({d.address})")
            return d.address
    return None


# list all the characteristics and return UUID if both write and notify are present
async def find_characteristic(address):
    candidates = []
    async with BleakClient(address) as client:
        print(f"\nConnected: {client.is_connected}")
        for service in client.services: 
            print(f"\nService: {service.uuid}")
            for char in service.characteristics:
                props = ",".join(char.properties)
                print(f"  Char: {char.uuid}  handle={hex(char.handle)}  props=[{props}]")

                has_write = "write" in char.properties or "write-without-response" in char.properties
                has_notify = "notify " in char.properties
                if has_write and has_notify:
                    candidates.append(char.uuid)
    return candidates


async def test(address, uuid):
    async with BleakClient(address) as client:
        valid_answer = asyncio.Event()

        def on_notify(sender, data):
            print(f"  [NOTIFY] {bytes(data).hex()}")
            parsed = parse_duml(bytes(data))
            print(f"  parse_duml -> {parsed}")
            if parsed.get("ok"):
                valid_answer.set()

        # activate notifications from a specific characteristic
        await client.start_notify(uuid, on_notify)

        frame = build_duml(0x00, 0x01, seq=1) 
        await client.write_gatt_char (uuid, frame, response=False)
        print(f"  wrote: {frame.hex()}")

        # Wait for answer
        try:
            await asyncio.wait_for(valid_answer.wait(), timeout=3)
            print(f"  -> {uuid}")
            found = True
        except asyncio.TimeoutError:
            print("  -> no valid answer")
            found = False

        await client.stop_notify(uuid )
        return found


async def main():
    address = await scan_for_drone()
    if address is None:
        print("drone not found")
        return

    candidates = await find_characteristic(address)
    if not candidates:
        print("No characteristic with write+notify found\n")
        return

    print(f"Candidates found: {candidates}\n")

    for uuid in  candidates:
        if await test(address, uuid):
            print(f"\nCHARACTERISTIC: {uuid}")
            break
    else:
        print("\nNo answer")


if __name__ == "__main__":
    asyncio.run(main())