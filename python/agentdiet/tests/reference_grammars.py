"""
Intention:
    Reference predicates of the strict grammars behind the typed string
    constraints (email addresses and lists, URLs, paths beneath a root,
    names under a prefix), written from the profile's text without regular
    expressions, for the differential tests (`test_grammars.py`,
    `test_properties_grammars.py`) and the reference evaluator.

Implementation details:
    - independent of the implementation: nothing here imports `agentdiet`
      (`test_reference_independence.py`), so a bug shared by the library
      and a reference cannot pass the tests.
    - letters are lowered in ASCII only: `str.lower()` would fold the
      Kelvin sign to `k`.

Usage tips:
    from reference_grammars import is_address
    is_address("alice@foo.com", ["foo.com"], include_subdomains=False)  # True
"""

import string

LOCAL_CHARACTER_SET = set(string.ascii_letters + string.digits + "_+-")
LABEL_CHARACTER_SET = set(string.ascii_letters + string.digits + "-")
PATH_CHARACTER_SET = set(string.ascii_letters + string.digits + "._ -")
NAME_CHARACTER_SET = set(string.ascii_letters + string.digits + "._/-")
URL_REST_CHARACTER_SET = {chr(code) for code in range(0x21, 0x7f)}
DEFAULT_PORT_BY_SCHEME = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def lower_ascii(text):
    return "".join(character.lower() if character.isascii() else character
                   for character in text)


def is_label(label):
    return (bool(label) and set(label) <= LABEL_CHARACTER_SET
            and not label.startswith("-") and not label.endswith("-"))


def is_allowed_domain(domain, domain_list, include_subdomains):
    lowered = lower_ascii(domain)
    if lowered in domain_list:
        return True
    if not include_subdomains:
        return False
    for allowed in domain_list:
        if lowered.endswith("." + allowed):
            subdomain = domain[:-len(allowed) - 1]
            if all(is_label(label) for label in subdomain.split(".")):
                return True
    return False


def is_address(value, domain_list, include_subdomains):
    if value.count("@") != 1:
        return False
    local, domain = value.split("@")
    atom_list = local.split(".")
    if not all(atom and set(atom) <= LOCAL_CHARACTER_SET for atom in atom_list):
        return False
    return is_allowed_domain(domain, domain_list, include_subdomains)


def is_address_list(value, domain_list, include_subdomains):
    item_list = value.split(",")
    for index, item in enumerate(item_list):
        if index and item.startswith(" "):
            item = item[1:]
        if not is_address(item, domain_list, include_subdomains):
            return False
    return True


def is_url(value, host_list, include_subdomains, scheme_list, port_list,
           default_scheme=None):
    scheme, separator, rest = value.partition("://")
    is_scheme = separator and lower_ascii(scheme) in scheme_list
    if is_scheme and is_url_rest(rest, host_list, include_subdomains, scheme_list, port_list):
        return True
    # without a scheme, the whole value is read as host, port and rest
    return default_scheme is not None and is_url_rest(value, host_list, include_subdomains,
                                                      scheme_list, port_list)


def is_url_rest(rest, host_list, include_subdomains, scheme_list, port_list):
    end = len(rest)
    for delimiter in ":/?#":
        position = rest.find(delimiter)
        if position != -1:
            end = min(end, position)
    host, after = rest[:end], rest[end:]
    if not is_allowed_domain(host, host_list, include_subdomains):
        return False

    if after.startswith(":"):
        end = len(after)
        for delimiter in "/?#":
            position = after.find(delimiter)
            if position != -1:
                end = min(end, position)
        port_text, after = after[1:end], after[end:]
        is_port = (bool(port_text) and set(port_text) <= set(string.digits)
                   and not port_text.startswith("0"))
        if not is_port or (port_list is not None and int(port_text) not in port_list):
            return False
    elif port_list is not None and not all(DEFAULT_PORT_BY_SCHEME.get(scheme) in port_list
                                           for scheme in scheme_list):
        return False

    return set(after) <= URL_REST_CHARACTER_SET


def is_path_beneath(value, root):
    if value == root:
        return True
    head = "/" if root == "/" else root + "/"
    if not value.startswith(head):
        return False
    segment_list = value[len(head):].split("/")
    return all(segment not in ("", ".", "..") and set(segment) <= PATH_CHARACTER_SET
               for segment in segment_list)


def is_name_under_prefix(value, prefix):
    return (value.startswith(prefix) and set(value) <= NAME_CHARACTER_SET
            and ".." not in value and "//" not in value and not value.endswith(".lock"))
