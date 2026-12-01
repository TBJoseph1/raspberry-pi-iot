# Scanner.py
import ipaddress
import subprocess
import xml.etree.ElementTree as ET
from getpass import getpass

import mysql.connector


def scan_device(address):
    # Run Nmap and have it return the results as XML.
    result = subprocess.run(
        ["nmap", "-n", "-sT", "-sV", "--version-light", "-oX", "-", address],
        capture_output=True,
        text=True,
        check=True,
        timeout=300,
    )
    return ET.fromstring(result.stdout)


def parse_results(root, address):
    rows = []

    for port in root.findall("./host/ports/port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue

        service = port.find("service")
        details = service.attrib if service is not None else {}
        name = details.get("name", "unknown")
        version = " ".join(
            value for value in (details.get("product"), details.get("version"))
            if value
        )

        # These are review suggestions. The scan confirms only the exposure.
        guidance = {
            "telnet": ("Telnet service exposed", "Disable Telnet if possible."),
            "http": ("HTTP service exposed", "Check whether HTTPS is available."),
            "ssh": ("SSH service exposed", "Review who can log in and how."),
        }
        concern, advice = guidance.get(
            name, ("Open service", "Verify that this service is needed.")
        )

        rows.append((
            address, int(port.get("portid")), port.get("protocol"),
            name, version, concern, advice,
        ))

    return rows


def save_results(rows):
    connection = mysql.connector.connect(
        host="localhost",
        user=input("MariaDB username: ").strip(),
        password=getpass("MariaDB password: "),
        database="Raspberrypi",
    )
    try:
        cursor = connection.cursor()
        try:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scan_results (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    ip_address VARCHAR(45),
                    port_number INT,
                    protocol VARCHAR(10),
                    service VARCHAR(100),
                    service_info TEXT,
                    potential_weakness TEXT,
                    recommendation TEXT
                )
            """)
            cursor.executemany("""
                INSERT INTO scan_results
                    (ip_address, port_number, protocol, service,
                     service_info, potential_weakness, recommendation)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """, rows)
            connection.commit()
        finally:
            cursor.close()
    finally:
        connection.close()


def main():
    address = str(ipaddress.IPv4Address(input("IoT device IPv4 address: ").strip()))
    root = scan_device(address)
    rows = parse_results(root, address)

    if not rows:
        print("Nmap reported no open ports. Check that the device is reachable.")
        return

    for ip, port, protocol, service, version, _, advice in rows:
        print(f"{ip}  {port}/{protocol}  {service} {version}".rstrip())
        print(f"  Recommendation: {advice}")

    save_results(rows)
    print(f"Saved {len(rows)} findings to MariaDB.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError,
            ET.ParseError, mysql.connector.Error) as error:
        print(f"Scanner error: {error}")
        raise SystemExit(1)
