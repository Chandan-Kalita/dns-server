import socket
import time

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


def parse_answer(data, pos):
    """Parse one RR starting at pos, return (record dict, next pos)."""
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


def parse_answers(data, pos, count):
    records = []
    for _ in range(count):
        record, pos = parse_answer(data, pos)
        records.append(record)
    return records


def min_ttl(records):
    if not records:
        return 0
    return min(r["ttl"] for r in records)


cache = {}


def cache_get(key):
    entry = cache.get(key)
    if entry is None:
        return None
    if entry["expire_at"] < time.time():
        cache.pop(key)
        return None
    return entry["response"]


def cache_set(key, response, ttl):
    cache[key] = {"response": response, "expire_at": time.time() + ttl}


def patch_id(new_id, response):
    return new_id + response[2:]


LOCAL_IP = "0.0.0.0"
LOCAL_PORT = 4010
UPSTREAM_DNS = ("8.8.8.8", 53)
BUFFER_SIZE = 4096

server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind((LOCAL_IP, LOCAL_PORT))

upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
upstream.settimeout(5.0)

print(f"DNS proxy listening on {LOCAL_IP}:{LOCAL_PORT}")

while True:
    data, client_addr = server.recvfrom(BUFFER_SIZE)

    try:
        domain, qtype, qclass, answer_section_start = parse_question(data)
        qtype_str = QTYPE_MAP.get(qtype, str(qtype))
        qclass_str = QCLASS_MAP.get(qclass, str(qclass))
        cache_key = f"{domain}:{qtype_str}"

        print(f"Query  {domain} {qtype_str} {qclass_str}")

        cached = cache_get(cache_key)
        if cached is not None:
            print(f"Cache hit  {cache_key}")
            server.sendto(patch_id(data[:2], cached), client_addr)
            continue

        upstream.sendto(data, UPSTREAM_DNS)
        response, _ = upstream.recvfrom(BUFFER_SIZE)

        # ANCOUNT is at bytes 6-7 of the DNS header
        ancount = (response[6] << 8) | response[7]
        records = parse_answers(response, answer_section_start, ancount)

        for r in records:
            print(f"Answer {r['name']} {r['type']} {r['class']} TTL={r['ttl']} {r['rdata']}")

        ttl = min_ttl(records)
        if ttl > 0:
            cache_set(cache_key, response, ttl)

        server.sendto(response, client_addr)

    except Exception as exc:
        print(f"Error processing query: {exc}")
