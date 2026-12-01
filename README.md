# Raspberry Pi IoT Security Scanner

## Project goal

For our cybersecurity Capstone at UNH, our team explored a question: Can we use a Raspberry Pi to find out which services an IoT device exposes on a network and identify settings worth reviewing? An open port gives us a starting point. Once we know which service is listening, we can investigate whether the device needs it and who should have access.

## My contribution

For my portfolio, I documented the scanning workflow and included `Scanner.py` so readers can follow one finding from the device to the database. The Python script connects three parts of the project: Nmap identifies open ports and services, Python turns the results into recommendations, and MariaDB stores the findings for later review.

## How it works

1. The user enters the IPv4 address of an IoT device on an authorized network.
2. The Raspberry Pi runs Nmap to check for open TCP ports and identify the services listening on them.
3. `Scanner.py` reads Nmap’s XML output. For each open port, it displays the port number, service name, and any product or version information Nmap found.
4. The script prints a recommendation for each service and saves the findings to MariaDB with a timestamp.

