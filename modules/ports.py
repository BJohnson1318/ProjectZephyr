def parse_port_spec(port_input):
    if "-" in port_input:
        ports = port_input.split("-")

        if len(ports) != 2:
            raise ValueError("Invalid port range format")

        ports[0] = int(ports[0])
        ports[1] = int(ports[1])

        if not 1 <= ports[0] <= 65535 or not 1 <= ports[1] <= 65535:
            raise ValueError("Port range is not fully within the allowed range of available ports")

        if ports[0] > ports[1]:
            raise ValueError("Starting port must be listed first")

        if ports[1] - ports[0] >= 10:
            raise ValueError("Port range exceeds maximum check range of 10 ports")

        all_ports = list(range(ports[0], ports[1] + 1))
        return all_ports

    else:
        port = int(port_input)

        if not 1 <= port <= 65535:
            raise ValueError("Port is not within the allowed range of available ports")

        return [port]
        