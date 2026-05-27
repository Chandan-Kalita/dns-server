import socket

QTYPE_MAP = {
    1: "A", 2: "NS", 3: "MD", 4: "MF", 5: "CNAME", 6: "SOA", 7: "MB",
    8: "MG", 9: "MR", 10: "NULL", 11: "WKS", 12: "PTR", 13: "HINFO",
    14: "MINFO", 15: "MX", 16: "TXT", 17: "RP", 18: "AFSDB", 19: "X25",
    20: "ISDN", 21: "RT", 22: "NSAP", 23: "NSAP-PTR", 24: "SIG", 25: "KEY",
    26: "PX", 27: "GPOS", 28: "AAAA", 29: "LOC", 30: "NXT", 31: "EID",
    32: "NIMLOC", 33: "SRV", 34: "ATMA", 35: "NAPTR", 36: "KX", 37: "CERT",
    38: "A6", 39: "DNAME", 40: "SINK", 41: "OPT", 42: "APL", 43: "DS",
    44: "SSHFP", 45: "IPSECKEY", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY",
    49: "DHCID", 50: "NSEC3", 51: "NSEC3PARAM", 52: "TLSA", 53: "SMIMEA",
    55: "HIP", 56: "NINFO", 57: "RKEY", 58: "TALINK", 59: "CDS",
    60: "CDNSKEY", 61: "OPENPGPKEY", 62: "CSYNC", 63: "ZONEMD",
    64: "SVCB", 65: "HTTPS", 99: "SPF", 108: "EUI48", 109: "EUI64",
    249: "TKEY", 250: "TSIG", 251: "IXFR", 252: "AXFR", 255: "ANY",
    256: "URI", 257: "CAA", 32768: "TA", 32769: "DLV",
}

QCLASS_MAP = {1: "IN", 2: "CS", 3: "CH", 4: "HS"}

DNS_HEADER_SIZE = 12

# One of the 13 root nameserver IPs (a.root-servers.net)
ROOT_NS = ("198.41.0.4", 53)


def read_uint16(data, pos):
    return (data[pos] << 8) | data[pos + 1], pos + 2


def read_uint32(data, pos):
    return (data[pos] << 24) | (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3], pos + 4


def read_name(data, pos):
    """Read a DNS name, following compression pointers (RFC 1035 §4.1.4)."""
    labels = []
    visited = set()
    original_end = None

    while True:
        if pos in visited:
            raise ValueError("Compression pointer loop detected")
        visited.add(pos)

        length = data[pos]

        if length == 0:
            pos += 1
            break

        # Compression pointer: top two bits are 11 (0xC0 mask)
        if (length & 0xC0) == 0xC0:
            if original_end is None:
                original_end = pos + 2
            offset = ((length & 0x3F) << 8) | data[pos + 1]
            pos = offset
            continue

        pos += 1
        labels.append(data[pos:pos + length].decode("ascii"))
        pos += length

    return ".".join(labels) + ("." if labels else ""), original_end or pos


def parse_question(data):
    """Returns (domain, qtype, qclass, offset_after_question)."""
    name, pos = read_name(data, DNS_HEADER_SIZE)
    qtype, pos = read_uint16(data, pos)
    qclass, pos = read_uint16(data, pos)
    return name, qtype, qclass, pos


def parse_rr(data, pos):
    """Parse one Resource Record. Returns (rr dict, next pos)."""
    name, pos = read_name(data, pos)
    rtype, pos = read_uint16(data, pos)
    rclass, pos = read_uint16(data, pos)
    ttl, pos = read_uint32(data, pos)
    rdlength, pos = read_uint16(data, pos)

    rdata = _decode_rdata(data, pos, rtype, rdlength)
    pos += rdlength

    return {
        "name": name,
        "type": QTYPE_MAP.get(rtype, str(rtype)),
        "rtype": rtype,
        "class": QCLASS_MAP.get(rclass, str(rclass)),
        "ttl": ttl,
        "rdata": rdata,
    }, pos


def _decode_rdata(data, pos, rtype, rdlength):
    if rtype == 1 and rdlength == 4:  # A
        return ".".join(str(data[pos + i]) for i in range(4))
    if rtype == 28 and rdlength == 16:  # AAAA
        groups = []
        for i in range(0, 16, 2):
            groups.append(f"{(data[pos + i] << 8) | data[pos + i + 1]:04x}")
        return ":".join(groups)
    if rtype in (2, 5, 12, 15, 39):  # NS, CNAME, PTR, MX (skip 2-byte pref), DNAME
        offset = pos + (2 if rtype == 15 else 0)
        name, _ = read_name(data, offset)
        return name
    # Fallback: hex
    return data[pos:pos + rdlength].hex()


def parse_sections(data):
    """
    Parse all four sections of a DNS message.
    Returns (answers, authority, additional) as lists of RR dicts.
    """
    ancount  = (data[6]  << 8) | data[7]
    nscount  = (data[8]  << 8) | data[9]
    arcount  = (data[10] << 8) | data[11]

    # skip the question section to find where answers start
    _, pos = read_name(data, DNS_HEADER_SIZE)
    pos += 4  # QTYPE + QCLASS

    answers, pos    = _parse_n_rrs(data, pos, ancount)
    authority, pos  = _parse_n_rrs(data, pos, nscount)
    additional, pos = _parse_n_rrs(data, pos, arcount)

    return answers, authority, additional


def _parse_n_rrs(data, pos, count):
    records = []
    for _ in range(count):
        rr, pos = parse_rr(data, pos)
        records.append(rr)
    return records, pos



# ---------------------------------------------------------------------------
# Recursive resolution
# ---------------------------------------------------------------------------

_resolve_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
_resolve_sock.settimeout(5.0)


def _send_query(query, server_addr):
    _resolve_sock.sendto(query, server_addr)
    response, _ = _resolve_sock.recvfrom(BUFFER_SIZE)
    return response


def recursive_resolve(query, ns_addr=ROOT_NS, depth=0):
    """
    Walk the DNS delegation tree starting from ns_addr.
    Returns the final response bytes or raises on failure.

    At each hop:
      1. Send the query to the current NS.
      2. If we get answers → done.
      3. If we get a referral (authority NS + glue A records) → follow it.
      4. If glue is missing → resolve the NS name first, then retry.
    """
    if depth > 20:
        raise RecursionError("Max recursion depth exceeded")

    print(f"  {'  ' * depth}asking {ns_addr[0]}")
    response = _send_query(query, ns_addr)

    answers, authority, additional = parse_sections(response)

    # Got actual answers — return the response packet as-is
    if answers:
        return response

    # Referral: authority section has NS records, additional has glue A records
    ns_records  = [rr for rr in authority   if rr["rtype"] == 2]   # NS
    glue_records = [rr for rr in additional if rr["rtype"] == 1]   # A

    if not ns_records:
        raise ValueError("No answers and no NS referral")

    # Build a map of ns-name → ip from the glue records in this response
    glue_map = {rr["name"]: rr["rdata"] for rr in glue_records}

    for ns_rr in ns_records:
        ns_name = ns_rr["rdata"]
        ns_ip = glue_map.get(ns_name)

        if ns_ip is None:
            # No glue — resolve the NS hostname first (separate recursive walk)
            print(f"  {'  ' * depth}no glue for {ns_name}, resolving it")
            try:
                ns_ip = _resolve_a(ns_name, depth + 1)
            except Exception:
                continue  # try next NS

        try:
            result = recursive_resolve(query, (ns_ip, 53), depth + 1)
            return result
        except Exception:
            continue  # try next NS

    raise ValueError(f"All NS servers failed for this query")


def _resolve_a(hostname, depth):
    """Resolve a hostname to an IPv4 address using recursive_resolve."""
    query = _build_query(hostname, qtype=1)
    response = recursive_resolve(query, ROOT_NS, depth)
    answers, _, _ = parse_sections(response)
    a_records = [rr for rr in answers if rr["rtype"] == 1]
    if not a_records:
        raise ValueError(f"No A record for {hostname}")
    return a_records[0]["rdata"]


def _build_query(domain, qtype=1):
    """Build a minimal DNS query packet for domain/qtype."""
    # Header: id=0x1234, flags=RD(recursion desired off — we do it ourselves),
    # qdcount=1, all others 0
    header = bytes([
        0x12, 0x34,  # transaction ID
        0x00, 0x00,  # flags: standard query, no RD
        0x00, 0x01,  # QDCOUNT = 1
        0x00, 0x00,  # ANCOUNT = 0
        0x00, 0x00,  # NSCOUNT = 0
        0x00, 0x00,  # ARCOUNT = 0
    ])

    # Encode QNAME: strip trailing dot, split on ".", length-prefix each label
    name = domain.rstrip(".")
    qname = b""
    for label in name.split("."):
        encoded = label.encode("ascii")
        qname += bytes([len(encoded)]) + encoded
    qname += b"\x00"

    # QTYPE + QCLASS (both 2 bytes, big-endian)
    question = qname + bytes([
        (qtype >> 8) & 0xFF, qtype & 0xFF,  # QTYPE
        0x00, 0x01,                          # QCLASS = IN
    ])

    return header + question


def patch_id(new_id, response):
    return new_id + response[2:]


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------

LOCAL_IP = "0.0.0.0"
LOCAL_PORT = 4010
BUFFER_SIZE = 4096

server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind((LOCAL_IP, LOCAL_PORT))

print(f"DNS recursive resolver listening on {LOCAL_IP}:{LOCAL_PORT}")

while True:
    data, client_addr = server.recvfrom(BUFFER_SIZE)

    try:
        domain, qtype, qclass, _ = parse_question(data)
        qtype_str  = QTYPE_MAP.get(qtype, str(qtype))
        qclass_str = QCLASS_MAP.get(qclass, str(qclass))

        print(f"Query {domain} {qtype_str} {qclass_str}")

        query = _build_query(domain, qtype)
        response = recursive_resolve(query, ROOT_NS)
        response = patch_id(data[:2], response)

        answers, _, _ = parse_sections(response)
        for r in answers:
            print(f"  {r['name']} {r['type']} {r['class']} TTL={r['ttl']} {r['rdata']}")

        server.sendto(response, client_addr)

    except Exception as exc:
        print(f"Error: {exc}")
